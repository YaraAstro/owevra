import type { PlaywrightPage } from '@owerva/browser';
import type {
  CoverageEntry,
  Environment,
  Evidence,
  Finding,
  TestResult,
} from '@owerva/schema';
import type { RecordResponsiveEvidence } from './overflow.js';

export const RESPONSIVE_LAYOUT_RULE_VERSION = '1.0.0';
export const RULE_RESPONSIVE_CLIPPING = 'OWERVA-RESP-CLIPPING';
export const RULE_RESPONSIVE_TEXT_OVERFLOW = 'OWERVA-RESP-TEXT-OVERFLOW';
export const RULE_RESPONSIVE_OVERLAP = 'OWERVA-RESP-OVERLAP';
export const RULE_RESPONSIVE_OBSTRUCTION = 'OWERVA-RESP-OBSTRUCTION';
export const RULE_RESPONSIVE_LAYOUT_SHIFT = 'OWERVA-RESP-LAYOUT-SHIFT';

export interface ResponsiveRuleMetadata {
  readonly id: string;
  readonly version: string;
  readonly title: string;
  readonly expectedState: string;
  readonly evidenceContract: readonly ('metrics' | 'screenshot')[];
}

export const RESPONSIVE_RULE_METADATA: Readonly<
  Record<string, ResponsiveRuleMetadata>
> = {
  [RULE_RESPONSIVE_CLIPPING]: {
    id: RULE_RESPONSIVE_CLIPPING,
    version: RESPONSIVE_LAYOUT_RULE_VERSION,
    title: 'Content clipping in constrained containers',
    expectedState:
      'Non-scrollable containers do not clip visible content beyond tolerance',
    evidenceContract: ['metrics', 'screenshot'],
  },
  [RULE_RESPONSIVE_TEXT_OVERFLOW]: {
    id: RULE_RESPONSIVE_TEXT_OVERFLOW,
    version: RESPONSIVE_LAYOUT_RULE_VERSION,
    title: 'Text overflow outside container bounds',
    expectedState:
      'Visible text wraps or fits within its container without unlabelled overflow',
    evidenceContract: ['metrics', 'screenshot'],
  },
  [RULE_RESPONSIVE_OVERLAP]: {
    id: RULE_RESPONSIVE_OVERLAP,
    version: RESPONSIVE_LAYOUT_RULE_VERSION,
    title: 'Unintended element overlap',
    expectedState:
      'Sibling and interactive elements do not unintentionally overlap',
    evidenceContract: ['metrics', 'screenshot'],
  },
  [RULE_RESPONSIVE_OBSTRUCTION]: {
    id: RULE_RESPONSIVE_OBSTRUCTION,
    version: RESPONSIVE_LAYOUT_RULE_VERSION,
    title: 'Interactive target obstruction via hit testing',
    expectedState:
      'Interactive controls are reachable at their hit-test center without obstruction',
    evidenceContract: ['metrics', 'screenshot'],
  },
  [RULE_RESPONSIVE_LAYOUT_SHIFT]: {
    id: RULE_RESPONSIVE_LAYOUT_SHIFT,
    version: RESPONSIVE_LAYOUT_RULE_VERSION,
    title: 'Unexpected post-load layout shift',
    expectedState:
      'Layout stabilizes within CLS <= 0.1 and key elements do not shift unexpectedly',
    evidenceContract: ['metrics', 'screenshot'],
  },
};

export interface ClippedElementSample {
  readonly selector: string;
  readonly overflowX: string;
  readonly overflowY: string;
  readonly clientWidth: number;
  readonly scrollWidth: number;
  readonly clientHeight: number;
  readonly scrollHeight: number;
  readonly isScrollContainer: boolean;
}

export interface TextOverflowSample {
  readonly selector: string;
  readonly textSnippet: string;
  readonly clientWidth: number;
  readonly scrollWidth: number;
  readonly textOverflow: string;
  readonly whiteSpace: string;
  readonly hasAccessibleLabel: boolean;
}

export interface OverlapSample {
  readonly selectorA: string;
  readonly selectorB: string;
  readonly overlapWidth: number;
  readonly overlapHeight: number;
  readonly positionA: string;
  readonly positionB: string;
  readonly contextualSticky: boolean;
}

export interface ObstructionSample {
  readonly targetSelector: string;
  readonly hitSelector: string | null;
  readonly hitIsStickyOrFixed: boolean;
  readonly centerX: number;
  readonly centerY: number;
}

export interface LayoutShiftSample {
  readonly clsScore: number;
  readonly entriesCount: number;
  readonly maxElementShiftPx: number;
}

export interface ResponsiveGeometrySnapshot {
  readonly clipped: readonly ClippedElementSample[];
  readonly textOverflows: readonly TextOverflowSample[];
  readonly overlaps: readonly OverlapSample[];
  readonly obstructions: readonly ObstructionSample[];
  readonly layoutShift: LayoutShiftSample;
}

/**
 * Collects DOM geometry, computed styles, hit-testing results, and layout shift
 * metrics from a live Playwright page.
 */
export async function collectResponsiveGeometry(
  page: PlaywrightPage,
  options: {
    readonly settleMs?: number;
    /** Controlled fixture action after the geometry baseline is captured. */
    readonly afterBaseline?: () => Promise<void>;
  } = {},
): Promise<ResponsiveGeometrySnapshot> {
  const settleMs = options.settleMs ?? 150;

  // Install CLS observer before settling if not already present, and capture initial positions
  const initialPositions = await page.evaluate(() => {
    const win = window as unknown as {
      __owervaCls?: number;
      __owervaClsEntries?: number;
      __owervaClsInstalled?: boolean;
    };
    if (!win.__owervaClsInstalled && typeof PerformanceObserver !== 'undefined') {
      win.__owervaClsInstalled = true;
      win.__owervaCls = 0;
      win.__owervaClsEntries = 0;
      try {
        const obs = new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            const ls = entry as unknown as {
              value?: number;
              hadRecentInput?: boolean;
            };
            if (!ls.hadRecentInput && typeof ls.value === 'number') {
              win.__owervaCls = (win.__owervaCls ?? 0) + ls.value;
              win.__owervaClsEntries = (win.__owervaClsEntries ?? 0) + 1;
            }
          }
        });
        obs.observe({ type: 'layout-shift', buffered: true });
      } catch {
        // layout-shift unsupported in this engine
      }
    }

    const tracked: Array<{ selector: string; top: number; left: number }> = [];
    const els = document.querySelectorAll('main, button, a, h1, [data-track-shift]');
    let idx = 0;
    for (const el of els) {
      idx += 1;
      const rect = el.getBoundingClientRect();
      const sel = el.id
        ? `#${el.id}`
        : `${el.tagName.toLowerCase()}:nth-of-type(${idx})`;
      tracked.push({ selector: sel, top: rect.top, left: rect.left });
      if (tracked.length >= 25) break;
    }
    return tracked;
  });

  await options.afterBaseline?.();

  if (settleMs > 0) {
    await page.waitForTimeout(settleMs);
  }

  return page.evaluate((initial) => {
    const cssSelector = (el: Element): string => {
      if (el.id) return `#${el.id}`;
      const tag = el.tagName.toLowerCase();
      const cls =
        typeof el.className === 'string' && el.className.trim()
          ? '.' + el.className.trim().split(/\s+/).slice(0, 2).join('.')
          : '';
      return `${tag}${cls}`;
    };

    const isVisible = (el: Element, style: CSSStyleDeclaration): boolean => {
      if (
        style.display === 'none' ||
        style.visibility === 'hidden' ||
        Number(style.opacity) === 0
      ) {
        return false;
      }
      if (el.getAttribute('aria-hidden') === 'true') return false;
      const rect = el.getBoundingClientRect();
      return rect.width > 0 && rect.height > 0;
    };

    const clipped: ClippedElementSample[] = [];
    const textOverflows: TextOverflowSample[] = [];
    const visibleBoxes: Array<{
      el: Element;
      selector: string;
      rect: DOMRect;
      style: CSSStyleDeclaration;
      isInteractive: boolean;
    }> = [];

    const allEls = Array.from(document.querySelectorAll('body *')).slice(0, 250);
    for (const el of allEls) {
      const style = window.getComputedStyle(el);
      if (!isVisible(el, style)) continue;
      const rect = el.getBoundingClientRect();

      const isInteractive = el.matches(
        'a[href], button, input, select, textarea, [role="button"]',
      );
      visibleBoxes.push({
        el,
        selector: cssSelector(el),
        rect,
        style,
        isInteractive,
      });

      const isScrollContainer =
        style.overflowX === 'auto' ||
        style.overflowX === 'scroll' ||
        style.overflowY === 'auto' ||
        style.overflowY === 'scroll' ||
        el.getAttribute('role') === 'region';

      // 1. Clipping: overflow hidden/clip with content exceeding box by > 2px
      if (
        !isScrollContainer &&
        (style.overflowX === 'hidden' ||
          style.overflowX === 'clip' ||
          style.overflowY === 'hidden' ||
          style.overflowY === 'clip')
      ) {
        const clippedX =
          (style.overflowX === 'hidden' || style.overflowX === 'clip') &&
          el.scrollWidth > el.clientWidth + 2;
        const clippedY =
          (style.overflowY === 'hidden' || style.overflowY === 'clip') &&
          el.scrollHeight > el.clientHeight + 2;
        if (clippedX || clippedY) {
          clipped.push({
            selector: cssSelector(el),
            overflowX: style.overflowX,
            overflowY: style.overflowY,
            clientWidth: el.clientWidth,
            scrollWidth: el.scrollWidth,
            clientHeight: el.clientHeight,
            scrollHeight: el.scrollHeight,
            isScrollContainer,
          });
        }
      }

      // 2. Text overflow
      if (
        el.matches('p, h1, h2, h3, h4, h5, h6, a, button, label, span, li') &&
        el.textContent &&
        el.textContent.trim().length > 0 &&
        el.scrollWidth > el.clientWidth + 2 &&
        !isScrollContainer
      ) {
        const hasLabel =
          Boolean(el.getAttribute('aria-label')) ||
          Boolean(el.getAttribute('title'));
        if (style.textOverflow !== 'ellipsis' || (isInteractive && !hasLabel)) {
          textOverflows.push({
            selector: cssSelector(el),
            textSnippet: el.textContent.trim().slice(0, 60),
            clientWidth: el.clientWidth,
            scrollWidth: el.scrollWidth,
            textOverflow: style.textOverflow,
            whiteSpace: style.whiteSpace,
            hasAccessibleLabel: hasLabel,
          });
        }
      }
    }

    // 3. Overlaps between non-ancestor visible elements (focus on interactive/text blocks)
    const overlaps: OverlapSample[] = [];
    for (let i = 0; i < visibleBoxes.length; i += 1) {
      const a = visibleBoxes[i]!;
      if (
        !a.isInteractive &&
        !a.el.matches('p, h1, h2, h3, h4, h5, h6, label, .card')
      ) {
        continue;
      }
      for (let j = i + 1; j < visibleBoxes.length; j += 1) {
        const b = visibleBoxes[j]!;
        if (
          !b.isInteractive &&
          !b.el.matches('p, h1, h2, h3, h4, h5, h6, label, .card')
        ) {
          continue;
        }
        if (a.el.contains(b.el) || b.el.contains(a.el)) continue;

        const overlapW =
          Math.min(a.rect.right, b.rect.right) -
          Math.max(a.rect.left, b.rect.left);
        const overlapH =
          Math.min(a.rect.bottom, b.rect.bottom) -
          Math.max(a.rect.top, b.rect.top);
        if (overlapW > 4 && overlapH > 4) {
          const aSticky =
            a.style.position === 'sticky' || a.style.position === 'fixed';
          const bSticky =
            b.style.position === 'sticky' || b.style.position === 'fixed';
          const contextualSticky =
            (aSticky || bSticky) && !a.isInteractive && !b.isInteractive;
          overlaps.push({
            selectorA: a.selector,
            selectorB: b.selector,
            overlapWidth: Math.round(overlapW),
            overlapHeight: Math.round(overlapH),
            positionA: a.style.position,
            positionB: b.style.position,
            contextualSticky,
          });
        }
      }
    }

    // 4. Obstruction / hit testing on interactive elements in viewport
    const obstructions: ObstructionSample[] = [];
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    for (const box of visibleBoxes) {
      if (!box.isInteractive) continue;
      if (box.style.pointerEvents === 'none') continue;
      const cx = box.rect.left + box.rect.width / 2;
      const cy = box.rect.top + box.rect.height / 2;
      if (cx < 0 || cy < 0 || cx > vw || cy > vh) continue;

      const hit = document.elementFromPoint(cx, cy);
      if (hit && hit !== box.el && !box.el.contains(hit) && !hit.contains(box.el)) {
        const hitStyle = window.getComputedStyle(hit);
        obstructions.push({
          targetSelector: box.selector,
          hitSelector: cssSelector(hit),
          hitIsStickyOrFixed:
            hitStyle.position === 'sticky' || hitStyle.position === 'fixed',
          centerX: Math.round(cx),
          centerY: Math.round(cy),
        });
      }
    }

    // 5. Layout shift
    const win = window as unknown as {
      __owervaCls?: number;
      __owervaClsEntries?: number;
    };
    let maxElementShiftPx = 0;
    const currentEls = document.querySelectorAll(
      'main, button, a, h1, [data-track-shift]',
    );
    let idx = 0;
    for (const el of currentEls) {
      const prev = initial[idx];
      idx += 1;
      if (!prev) break;
      const rect = el.getBoundingClientRect();
      const delta = Math.max(
        Math.abs(rect.top - prev.top),
        Math.abs(rect.left - prev.left),
      );
      if (delta > maxElementShiftPx) maxElementShiftPx = delta;
    }

    return {
      clipped,
      textOverflows,
      overlaps,
      obstructions,
      layoutShift: {
        clsScore: Number((win.__owervaCls ?? 0).toFixed(4)),
        entriesCount: win.__owervaClsEntries ?? 0,
        maxElementShiftPx: Math.round(maxElementShiftPx),
      },
    };
  }, initialPositions);
}

export interface EvaluateResponsiveRulesInput {
  readonly runId: string;
  readonly targetId: string;
  readonly environment: Environment;
  readonly geometry: ResponsiveGeometrySnapshot;
  readonly screenshotMode: 'never' | 'on-failure' | 'always';
  readonly recordEvidence: RecordResponsiveEvidence;
  readonly captureScreenshot?: () => Promise<Buffer | undefined>;
  readonly planned?: boolean;
}

export interface EvaluateResponsiveRulesOutput {
  readonly results: readonly TestResult[];
  readonly coverage: readonly CoverageEntry[];
  readonly findings: readonly Finding[];
  readonly artifacts: readonly Evidence[];
}

async function emitRuleOutcome(params: {
  readonly ruleId: string;
  readonly input: EvaluateResponsiveRulesInput;
  readonly failed: boolean;
  readonly actual: string;
  readonly remediation: string;
  readonly metricsPayload: unknown;
  readonly artifacts: Evidence[];
}): Promise<{ result: TestResult; coverage: CoverageEntry; finding?: Finding }> {
  const { ruleId, input, failed, actual, remediation, metricsPayload, artifacts } =
    params;
  const meta = RESPONSIVE_RULE_METADATA[ruleId]!;
  const planned = input.planned ?? true;
  const evidenceIds: string[] = [];

  try {
    const metricsEv = await input.recordEvidence({
      kind: 'metrics',
      mime: 'application/json',
      content: JSON.stringify(metricsPayload, null, 2),
      source: '@owerva/auditor-responsive',
      sourceVersion: RESPONSIVE_LAYOUT_RULE_VERSION,
      hint: ruleId.toLowerCase(),
    });
    artifacts.push(metricsEv);
    evidenceIds.push(metricsEv.id);
  } catch (err) {
    const reason = `Failed to record metrics evidence for ${ruleId}: ${err instanceof Error ? err.message : String(err)}`;
    return {
      result: {
        ruleId,
        ruleVersion: RESPONSIVE_LAYOUT_RULE_VERSION,
        targetId: input.targetId,
        outcome: 'scanner-error',
        evidenceIds: [],
        reason,
      },
      coverage: {
        targetId: input.targetId,
        ruleId,
        environment: input.environment,
        planned,
        outcome: 'scanner-error',
        reason,
      },
    };
  }

  if (!failed) {
    return {
      result: {
        ruleId,
        ruleVersion: RESPONSIVE_LAYOUT_RULE_VERSION,
        targetId: input.targetId,
        outcome: 'passed',
        evidenceIds,
      },
      coverage: {
        targetId: input.targetId,
        ruleId,
        environment: input.environment,
        planned,
        outcome: 'passed',
      },
    };
  }

  if (input.screenshotMode !== 'never' && input.captureScreenshot) {
    try {
      const buf = await input.captureScreenshot();
      if (buf && buf.byteLength > 0) {
        const shotEv = await input.recordEvidence({
          kind: 'screenshot',
          mime: 'image/png',
          content: buf,
          source: '@owerva/auditor-responsive',
          sourceVersion: RESPONSIVE_LAYOUT_RULE_VERSION,
          hint: ruleId.toLowerCase(),
        });
        artifacts.push(shotEv);
        evidenceIds.push(shotEv.id);
      }
    } catch {
      // Metrics evidence still satisfies the evidence contract if screenshot fails
    }
  }

  return {
    result: {
      ruleId,
      ruleVersion: RESPONSIVE_LAYOUT_RULE_VERSION,
      targetId: input.targetId,
      outcome: 'failed',
      evidenceIds,
      reason: actual,
    },
    coverage: {
      targetId: input.targetId,
      ruleId,
      environment: input.environment,
      planned,
      outcome: 'failed',
      reason: actual,
    },
    finding: {
      observationId: `obs-${input.runId}-${ruleId.toLowerCase()}`,
      ruleId,
      ruleVersion: RESPONSIVE_LAYOUT_RULE_VERSION,
      targetId: input.targetId,
      location: { url: input.targetId },
      environment: input.environment,
      severity: 'medium',
      confidence: 'high',
      verification: 'verified',
      lifecycle: 'open',
      evidenceIds,
      expected: meta.expectedState,
      actual,
      remediation,
    },
  };
}

/**
 * Evaluates clipping, text overflow, overlaps, hit-test obstruction, and layout shift.
 */
export async function evaluateExtendedResponsiveRules(
  input: EvaluateResponsiveRulesInput,
): Promise<EvaluateResponsiveRulesOutput> {
  const results: TestResult[] = [];
  const coverage: CoverageEntry[] = [];
  const findings: Finding[] = [];
  const artifacts: Evidence[] = [];

  const { geometry } = input;
  const nonContextualOverlaps = geometry.overlaps.filter(
    (o) => !o.contextualSticky,
  );
  const clsFailed =
    geometry.layoutShift.clsScore > 0.1 ||
    geometry.layoutShift.maxElementShiftPx > 10;

  const checks = [
    {
      ruleId: RULE_RESPONSIVE_CLIPPING,
      failed: geometry.clipped.length > 0,
      actual:
        geometry.clipped.length > 0
          ? `Clipped content in ${geometry.clipped.length} container(s): ${geometry.clipped[0]!.selector}`
          : 'No clipped containers',
      remediation:
        'Remove fixed height/overflow clipping or make the container intentionally scrollable.',
      metricsPayload: { ruleId: RULE_RESPONSIVE_CLIPPING, clipped: geometry.clipped },
    },
    {
      ruleId: RULE_RESPONSIVE_TEXT_OVERFLOW,
      failed: geometry.textOverflows.length > 0,
      actual:
        geometry.textOverflows.length > 0
          ? `Text overflow in ${geometry.textOverflows.length} element(s): ${geometry.textOverflows[0]!.selector}`
          : 'No text overflow',
      remediation:
        'Allow wrapping (overflow-wrap: anywhere) or provide accessible labels when truncating.',
      metricsPayload: {
        ruleId: RULE_RESPONSIVE_TEXT_OVERFLOW,
        textOverflows: geometry.textOverflows,
      },
    },
    {
      ruleId: RULE_RESPONSIVE_OVERLAP,
      failed: nonContextualOverlaps.length > 0,
      actual:
        nonContextualOverlaps.length > 0
          ? `Unintended overlap between ${nonContextualOverlaps[0]!.selectorA} and ${nonContextualOverlaps[0]!.selectorB}`
          : 'No unintended element overlaps',
      remediation:
        'Adjust layout spacing/positioning so sibling and interactive elements do not overlap.',
      metricsPayload: {
        ruleId: RULE_RESPONSIVE_OVERLAP,
        overlaps: geometry.overlaps,
      },
    },
    {
      ruleId: RULE_RESPONSIVE_OBSTRUCTION,
      failed: geometry.obstructions.length > 0,
      actual:
        geometry.obstructions.length > 0
          ? `Interactive target ${geometry.obstructions[0]!.targetSelector} obstructed at hit-test center by ${geometry.obstructions[0]!.hitSelector ?? 'unknown'}`
          : 'All interactive targets unobstructed',
      remediation:
        'Ensure overlays, sticky headers, or sibling elements do not intercept pointer hit-testing on interactive controls.',
      metricsPayload: {
        ruleId: RULE_RESPONSIVE_OBSTRUCTION,
        obstructions: geometry.obstructions,
      },
    },
    {
      ruleId: RULE_RESPONSIVE_LAYOUT_SHIFT,
      failed: clsFailed,
      actual: clsFailed
        ? `Layout shift exceeded threshold (CLS=${geometry.layoutShift.clsScore}, maxElementShift=${geometry.layoutShift.maxElementShiftPx}px)`
        : 'Layout stable within CLS <= 0.1',
      remediation:
        'Reserve explicit dimensions for late-loading banners, images, and dynamic slots.',
      metricsPayload: {
        ruleId: RULE_RESPONSIVE_LAYOUT_SHIFT,
        layoutShift: geometry.layoutShift,
      },
    },
  ];

  for (const check of checks) {
    const out = await emitRuleOutcome({
      ruleId: check.ruleId,
      input,
      failed: check.failed,
      actual: check.actual,
      remediation: check.remediation,
      metricsPayload: check.metricsPayload,
      artifacts,
    });
    results.push(out.result);
    coverage.push(out.coverage);
    if (out.finding) findings.push(out.finding);
  }

  return { results, coverage, findings, artifacts };
}
