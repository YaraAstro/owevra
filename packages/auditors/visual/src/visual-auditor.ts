import {
  DEFAULT_CLOCK_SETTINGS,
  DEFAULT_MATRIX_LOCALE,
  DEFAULT_MATRIX_SCALE,
  DEFAULT_MATRIX_TIMEZONE,
  LIVE_CLOCK_SETTINGS,
  runApprovedBrowserSession,
  type BrowserSessionScope,
  type PlaywrightPage,
} from '@owerva/browser';
import type {
  BrowserName,
  CoverageEntry,
  Environment,
  Evidence,
  Finding,
  MaskConfig,
  MaskRect,
  Sha256Hex,
  TestResult,
  Viewport,
  VisualBaseline,
} from '@owerva/schema';
import {
  computeCaptureHash,
  isApprovedBaseline,
} from './baseline-store.js';
import {
  DEFAULT_PIXEL_THRESHOLD,
  DEFAULT_VISUAL_TOLERANCE,
  compareVisualBuffers,
  type ComparableCaptureSettings,
} from './pixel-diff.js';

export const VISUAL_RULE_ID = 'OWERVA-VISUAL-BASELINE';
export const VISUAL_RULE_VERSION = '1.0.0';

const DETERMINISTIC_CSS =
  '*, *::before, *::after { ' +
  'animation-duration: 0s !important; ' +
  'animation-delay: 0s !important; ' +
  'animation-iteration-count: 1 !important; ' +
  'transition-duration: 0s !important; ' +
  'transition-delay: 0s !important; ' +
  'caret-color: transparent !important; ' +
  '}';

export interface RecordVisualEvidence {
  (input: {
    readonly kind: 'screenshot' | 'metrics';
    readonly mime: string;
    readonly content: Buffer | string;
    readonly source: string;
    readonly sourceVersion: string;
    readonly hint?: string;
  }): Promise<Evidence>;
}

export interface CaptureDeterministicScreenshotInput {
  readonly targetUrl: string;
  readonly scenario?: string;
  readonly state?: string;
  readonly scope: BrowserSessionScope;
  readonly browser?: BrowserName;
  readonly viewport?: Viewport;
  readonly scale?: number;
  readonly locale?: string;
  readonly timezoneId?: string;
  readonly fixedTime?: string;
  readonly fullPage?: boolean;
  readonly contentReadyTimeoutMs?: number;
  readonly maskSelectors?: readonly string[];
  readonly preparePage?: (page: PlaywrightPage) => Promise<void>;
  readonly signal?: AbortSignal;
}

export type CaptureDeterministicScreenshotResult =
  | {
      readonly outcome: 'completed';
      readonly buffer: Buffer;
      readonly captureHash: Sha256Hex;
      readonly browserVersion: string;
      readonly resolvedMasks: readonly MaskRect[];
      readonly settings: ComparableCaptureSettings;
    }
  | {
      readonly outcome: 'not-tested' | 'scanner-error';
      readonly reason: string;
    };

export async function captureDeterministicScreenshot(
  input: CaptureDeterministicScreenshotInput,
): Promise<CaptureDeterministicScreenshotResult> {
  const browser: BrowserName = input.browser ?? 'chromium';
  const viewport: Viewport = input.viewport ?? { width: 1280, height: 720 };
  const scale = input.scale ?? DEFAULT_MATRIX_SCALE;
  const locale = input.locale ?? DEFAULT_MATRIX_LOCALE;
  const timezoneId = input.timezoneId ?? DEFAULT_MATRIX_TIMEZONE;
  const fixedTime = input.fixedTime ?? DEFAULT_CLOCK_SETTINGS.fixedTime;
  const scenario = input.scenario ?? 'default';
  const state = input.state ?? 'default';

  const session = await runApprovedBrowserSession(
    {
      browser,
      viewport,
      deviceScaleFactor: scale,
      locale,
      timezoneId,
      clockSettings: LIVE_CLOCK_SETTINGS,
      run: async (page, context) => {
        const response = await page.goto(input.targetUrl, {
          waitUntil: 'commit',
          timeout: 15_000,
        });
        if (!response) {
          throw new Error(`No response received for ${input.targetUrl}`);
        }
        if (response.status() < 200 || response.status() >= 400) {
          throw new Error(`Visual capture received HTTP ${response.status()} for ${input.targetUrl}`);
        }
        await page.locator('body').waitFor({ state: 'attached', timeout: 10_000 });
        await page.waitForFunction(() => {
          const text = document.body?.innerText.trim() ?? '';
          if (text.length < 20) return false;
          return Array.from(document.images)
            .filter((img) => {
              const box = img.getBoundingClientRect();
              return box.width > 0 && box.height > 0 && box.top < innerHeight && box.bottom > 0;
            })
            .every((img) => img.complete && img.naturalWidth > 0);
        }, undefined, { timeout: input.contentReadyTimeoutMs ?? 10_000 });

        if (fixedTime && typeof context.clock?.install === 'function') {
          await context.clock.install({ time: new Date(fixedTime) });
        }

        await page.addStyleTag({ content: DETERMINISTIC_CSS });
        const fontsReady = await Promise.race([
          page.evaluate(async () => {
            if (document.fonts && typeof document.fonts.ready?.then === 'function') {
              await document.fonts.ready;
            }
          }).then(() => true),
          new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 5_000)),
        ]);
        if (!fontsReady) {
          throw new Error('Visual capture stopped because fonts did not become ready within 5 seconds');
        }

        if (input.preparePage) {
          await input.preparePage(page);
        }

        const resolvedMasks: MaskRect[] = [];
        for (const selector of input.maskSelectors ?? []) {
          const locators = await page.locator(selector).all();
          for (const loc of locators) {
            const box = await loc.boundingBox();
            if (box && box.width >= 1 && box.height >= 1) {
              resolvedMasks.push({
                x: Math.max(0, Math.floor(box.x * scale)),
                y: Math.max(0, Math.floor(box.y * scale)),
                width: Math.max(1, Math.ceil(box.width * scale)),
                height: Math.max(1, Math.ceil(box.height * scale)),
                label: selector,
              });
            }
          }
        }

        const buffer = await page.screenshot({
          fullPage: input.fullPage ?? false,
          animations: 'disabled',
        });

        const browserVersion = context.browser()?.version() ?? 'unknown';
        return { buffer, browserVersion, resolvedMasks };
      },
    },
    input.scope,
    input.signal,
  );

  if (session.outcome !== 'completed') {
    return {
      outcome: session.outcome,
      reason: session.reason,
    };
  }

  return {
    outcome: 'completed',
    buffer: session.value.buffer,
    captureHash: computeCaptureHash(session.value.buffer),
    browserVersion: session.value.browserVersion,
    resolvedMasks: session.value.resolvedMasks,
    settings: {
      target: input.targetUrl,
      scenario,
      state,
      browser,
      browserVersion: session.value.browserVersion,
      viewport,
      scale,
      locale,
      timezoneId,
    },
  };
}

export interface VisualComparisonSummary {
  readonly target: string;
  readonly scenario: string;
  readonly state: string;
  readonly comparable: boolean;
  readonly incomparabilityReasons: readonly string[];
  readonly outcome:
    | 'passed'
    | 'manual-review'
    | 'incomparable'
    | 'not-tested'
    | 'scanner-error';
  readonly changedPixelRatio?: number;
  readonly screenshots: {
    readonly before?: string;
    readonly after?: string;
    readonly diff?: string;
  };
  readonly comparableSettings: {
    readonly browser: BrowserName;
    readonly browserVersion?: string;
    readonly viewport: Viewport;
    readonly scale: number;
    readonly locale: string;
    readonly timezoneId: string;
  };
  readonly coverage?: {
    readonly totalPixels: number;
    readonly maskedPixels: number;
    readonly comparablePixels: number;
    readonly changedPixels: number;
  };
}

export interface RunVisualComparisonInput {
  readonly runId: string;
  readonly targetUrl: string;
  readonly scenario?: string;
  readonly state?: string;
  readonly scope: BrowserSessionScope;
  readonly baseline?: VisualBaseline;
  readonly baselineBuffer?: Buffer;
  readonly maskConfig?: Partial<MaskConfig>;
  readonly browser?: BrowserName;
  readonly viewport?: Viewport;
  readonly scale?: number;
  readonly locale?: string;
  readonly timezoneId?: string;
  readonly fixedTime?: string;
  readonly fullPage?: boolean;
  readonly tolerance?: number;
  readonly pixelThreshold?: number;
  readonly includeAA?: boolean;
  readonly preparePage?: (page: PlaywrightPage) => Promise<void>;
  readonly recordEvidence: RecordVisualEvidence;
  readonly signal?: AbortSignal;
}

export interface RunVisualComparisonOutput {
  readonly outcome:
    | 'passed'
    | 'manual-review'
    | 'incomparable'
    | 'not-tested'
    | 'scanner-error';
  readonly results: readonly TestResult[];
  readonly findings: readonly Finding[];
  readonly coverage: readonly CoverageEntry[];
  readonly artifacts: readonly Evidence[];
  readonly comparisonSummary: VisualComparisonSummary;
  readonly actualCapture?: {
    readonly buffer: Buffer;
    readonly captureHash: Sha256Hex;
    readonly browserVersion: string;
    readonly resolvedMasks: readonly MaskRect[];
  };
}

export async function runVisualComparison(
  input: RunVisualComparisonInput,
): Promise<RunVisualComparisonOutput> {
  const browser: BrowserName = input.browser ?? 'chromium';
  const viewport: Viewport = input.viewport ?? { width: 1280, height: 720 };
  const scale = input.scale ?? DEFAULT_MATRIX_SCALE;
  const locale = input.locale ?? DEFAULT_MATRIX_LOCALE;
  const timezoneId = input.timezoneId ?? DEFAULT_MATRIX_TIMEZONE;
  const scenario = input.scenario ?? 'default';
  const state = input.state ?? 'default';
  const env: Environment = { browser, viewport };

  if (!isApprovedBaseline(input.baseline) || !input.baselineBuffer || input.baseline?.ruleVersion !== VISUAL_RULE_VERSION ||
      (input.baselineBuffer && input.baseline && computeCaptureHash(input.baselineBuffer) !== input.baseline.captureHash)) {
    const reason =
      'No approved visual baseline available; latest screenshot is never auto-promoted to baseline';
    return {
      outcome: 'not-tested',
      results: [
        {
          ruleId: VISUAL_RULE_ID,
          ruleVersion: VISUAL_RULE_VERSION,
          targetId: input.targetUrl,
          outcome: 'not-tested',
          evidenceIds: [],
          reason,
        },
      ],
      findings: [],
      coverage: [
        {
          targetId: input.targetUrl,
          ruleId: VISUAL_RULE_ID,
          environment: env,
          planned: true,
          outcome: 'not-tested',
          reason,
        },
      ],
      artifacts: [],
      comparisonSummary: {
        target: input.targetUrl,
        scenario,
        state,
        comparable: false,
        incomparabilityReasons: [reason],
        outcome: 'not-tested',
        screenshots: {},
        comparableSettings: {
          browser,
          viewport,
          scale,
          locale,
          timezoneId,
        },
      },
    };
  }

  const baseline = input.baseline!;
  const combinedSelectors = [
    ...(baseline.maskConfig.selectors ?? []),
    ...(input.maskConfig?.selectors ?? []),
  ];

  const capture = await captureDeterministicScreenshot({
    targetUrl: input.targetUrl,
    scenario,
    state,
    scope: input.scope,
    browser,
    viewport,
    scale,
    locale,
    timezoneId,
    ...(input.fixedTime ? { fixedTime: input.fixedTime } : {}),
    ...(input.fullPage !== undefined ? { fullPage: input.fullPage } : {}),
    maskSelectors: combinedSelectors,
    ...(input.preparePage ? { preparePage: input.preparePage } : {}),
    ...(input.signal ? { signal: input.signal } : {}),
  });

  if (capture.outcome !== 'completed') {
    return {
      outcome: capture.outcome,
      results: [
        {
          ruleId: VISUAL_RULE_ID,
          ruleVersion: VISUAL_RULE_VERSION,
          targetId: input.targetUrl,
          outcome: capture.outcome,
          evidenceIds: [],
          reason: capture.reason,
        },
      ],
      findings: [],
      coverage: [
        {
          targetId: input.targetUrl,
          ruleId: VISUAL_RULE_ID,
          environment: env,
          planned: true,
          outcome: capture.outcome,
          reason: capture.reason,
        },
      ],
      artifacts: [],
      comparisonSummary: {
        target: input.targetUrl,
        scenario,
        state,
        comparable: false,
        incomparabilityReasons: [capture.reason],
        outcome: capture.outcome,
        screenshots: {},
        comparableSettings: {
          browser,
          viewport,
          scale,
          locale,
          timezoneId,
        },
      },
    };
  }

  const artifacts: Evidence[] = [];
  const beforeEvidence = await input.recordEvidence({
    kind: 'screenshot',
    mime: 'image/png',
    content: input.baselineBuffer,
    source: '@owerva/auditor-visual',
    sourceVersion: VISUAL_RULE_VERSION,
    hint: 'visual-before',
  });
  artifacts.push(beforeEvidence);

  const afterEvidence = await input.recordEvidence({
    kind: 'screenshot',
    mime: 'image/png',
    content: capture.buffer,
    source: '@owerva/auditor-visual',
    sourceVersion: VISUAL_RULE_VERSION,
    hint: 'visual-after',
  });
  artifacts.push(afterEvidence);

  const allMasks: MaskRect[] = [
    ...(baseline.maskConfig.regions ?? []),
    ...(input.maskConfig?.regions ?? []),
    ...capture.resolvedMasks,
  ];

  const diffResult = compareVisualBuffers({
    baselineBuffer: input.baselineBuffer,
    actualBuffer: capture.buffer,
    baselineSettings: {
      target: baseline.target,
      scenario: baseline.scenario,
      state: baseline.state,
      browser: baseline.browser,
      browserVersion: baseline.browserVersion,
      viewport: baseline.viewport,
      scale: baseline.scale,
      locale: baseline.locale,
      timezoneId: baseline.timezoneId,
    },
    actualSettings: capture.settings,
    masks: allMasks,
    tolerance: input.tolerance ?? DEFAULT_VISUAL_TOLERANCE,
    pixelThreshold: input.pixelThreshold ?? DEFAULT_PIXEL_THRESHOLD,
    includeAA: input.includeAA ?? false,
  });

  if (diffResult.status === 'incomparable') {
    const reason = diffResult.reasons.join('; ');
    return {
      outcome: 'incomparable',
      results: [
        {
          ruleId: VISUAL_RULE_ID,
          ruleVersion: VISUAL_RULE_VERSION,
          targetId: input.targetUrl,
          outcome: 'not-tested',
          evidenceIds: [beforeEvidence.id, afterEvidence.id],
          reason,
        },
      ],
      findings: [],
      coverage: [
        {
          targetId: input.targetUrl,
          ruleId: VISUAL_RULE_ID,
          environment: env,
          planned: true,
          outcome: 'not-tested',
          reason,
        },
      ],
      artifacts,
      comparisonSummary: {
        target: input.targetUrl,
        scenario,
        state,
        comparable: false,
        incomparabilityReasons: diffResult.reasons,
        outcome: 'incomparable',
        screenshots: {
          before: beforeEvidence.relativeKey,
          after: afterEvidence.relativeKey,
        },
        comparableSettings: {
          browser,
          browserVersion: capture.browserVersion,
          viewport,
          scale,
          locale,
          timezoneId,
        },
      },
      actualCapture: {
        buffer: capture.buffer,
        captureHash: capture.captureHash,
        browserVersion: capture.browserVersion,
        resolvedMasks: capture.resolvedMasks,
      },
    };
  }

  const diffEvidence = await input.recordEvidence({
    kind: 'screenshot',
    mime: 'image/png',
    content: diffResult.diffBuffer,
    source: '@owerva/auditor-visual',
    sourceVersion: VISUAL_RULE_VERSION,
    hint: 'visual-diff',
  });
  artifacts.push(diffEvidence);

  const metricsEvidence = await input.recordEvidence({
    kind: 'metrics',
    mime: 'application/json',
    content: JSON.stringify(
      {
        target: input.targetUrl,
        scenario,
        state,
        baselineId: baseline.baselineId,
        approvedRunId: baseline.approvedRunId,
        captureHash: capture.captureHash,
        changedPixels: diffResult.changedPixels,
        maskedPixels: diffResult.maskedPixels,
        comparablePixels: diffResult.comparablePixels,
        totalPixels: diffResult.totalPixels,
        changedPixelRatio: diffResult.changedPixelRatio,
        tolerance: diffResult.tolerance,
      },
      null,
      2,
    ),
    source: '@owerva/auditor-visual',
    sourceVersion: VISUAL_RULE_VERSION,
    hint: 'visual-metrics',
  });
  artifacts.push(metricsEvidence);

  const evidenceIds = [
    beforeEvidence.id,
    afterEvidence.id,
    diffEvidence.id,
    metricsEvidence.id,
  ];

  const comparisonSummary: VisualComparisonSummary = {
    target: input.targetUrl,
    scenario,
    state,
    comparable: true,
    incomparabilityReasons: [],
    outcome: diffResult.status === 'changed' ? 'manual-review' : 'passed',
    changedPixelRatio: diffResult.changedPixelRatio,
    screenshots: {
      before: beforeEvidence.relativeKey,
      after: afterEvidence.relativeKey,
      diff: diffEvidence.relativeKey,
    },
    comparableSettings: {
      browser,
      browserVersion: capture.browserVersion,
      viewport,
      scale,
      locale,
      timezoneId,
    },
    coverage: {
      totalPixels: diffResult.totalPixels,
      maskedPixels: diffResult.maskedPixels,
      comparablePixels: diffResult.comparablePixels,
      changedPixels: diffResult.changedPixels,
    },
  };

  if (diffResult.status === 'matched') {
    return {
      outcome: 'passed',
      results: [
        {
          ruleId: VISUAL_RULE_ID,
          ruleVersion: VISUAL_RULE_VERSION,
          targetId: input.targetUrl,
          outcome: 'passed',
          evidenceIds,
        },
      ],
      findings: [],
      coverage: [
        {
          targetId: input.targetUrl,
          ruleId: VISUAL_RULE_ID,
          environment: env,
          planned: true,
          outcome: 'passed',
        },
      ],
      artifacts,
      comparisonSummary,
      actualCapture: {
        buffer: capture.buffer,
        captureHash: capture.captureHash,
        browserVersion: capture.browserVersion,
        resolvedMasks: capture.resolvedMasks,
      },
    };
  }

  const pct = (diffResult.changedPixelRatio * 100).toFixed(2);
  const reviewReason = `Visual change detected (${pct}% changed pixels across ${diffResult.comparablePixels} comparable pixels, tolerance ${(diffResult.tolerance * 100).toFixed(2)}%); flagged for human review rather than auto-labeling as defect`;

  return {
    outcome: 'manual-review',
    results: [
      {
        ruleId: VISUAL_RULE_ID,
        ruleVersion: VISUAL_RULE_VERSION,
        targetId: input.targetUrl,
        outcome: 'manual-review',
        evidenceIds,
        reason: reviewReason,
      },
    ],
    findings: [
      {
        observationId: `obs-${input.runId}-visual-${scenario}-${state}`,
        ruleId: VISUAL_RULE_ID,
        ruleVersion: VISUAL_RULE_VERSION,
        targetId: input.targetUrl,
        location: { url: input.targetUrl },
        environment: env,
        severity: 'medium',
        confidence: 'high',
        verification: 'manual-review',
        lifecycle: 'open',
        evidenceIds,
        expected: `Visual capture matches approved baseline '${baseline.baselineId}' within ${(diffResult.tolerance * 100).toFixed(2)}% tolerance`,
        actual: `${pct}% changed pixels (${diffResult.changedPixels}/${diffResult.comparablePixels})`,
        remediation:
          'Review before/after/diff screenshots: approve as new baseline if intentional redesign, or fix regression if unintended',
        manualReviewReason: reviewReason,
      },
    ],
    coverage: [
      {
        targetId: input.targetUrl,
        ruleId: VISUAL_RULE_ID,
        environment: env,
        planned: true,
        outcome: 'manual-review',
        reason: reviewReason,
      },
    ],
    artifacts,
    comparisonSummary,
    actualCapture: {
      buffer: capture.buffer,
      captureHash: capture.captureHash,
      browserVersion: capture.browserVersion,
      resolvedMasks: capture.resolvedMasks,
    },
  };
}
