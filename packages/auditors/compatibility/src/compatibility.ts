import {
  HEADLESS_EMULATION_NOTE,
  getEngineCoverageNote,
  type PageSnapshot,
} from '@owerva/browser';
import type {
  BrowserName,
  CoverageEntry,
  Environment,
  Evidence,
  Finding,
  TestResult,
} from '@owerva/schema';

export const COMPAT_RULE_VERSION = '1.0.0';
export const COMPAT_RULE_NAVIGATION_PARITY = 'OWERVA-COMPAT-NAVIGATION-PARITY';
export const COMPAT_RULE_CONSOLE_FAILURE = 'OWERVA-COMPAT-CONSOLE-FAILURE';
export const COMPAT_RULE_RENDERING_ADVISORY = 'OWERVA-COMPAT-RENDERING-ADVISORY';

export const COMPAT_RULES = [
  COMPAT_RULE_NAVIGATION_PARITY,
  COMPAT_RULE_CONSOLE_FAILURE,
  COMPAT_RULE_RENDERING_ADVISORY,
] as const;

export interface CompatibilityObservation {
  readonly targetId: string;
  readonly finalUrl: string;
  readonly environment: Environment;
  readonly snapshot: PageSnapshot;
  readonly evidenceIds: readonly string[];
}

export interface RecordCompatibilityEvidence {
  (input: {
    readonly kind: 'metrics' | 'network-log';
    readonly mime: string;
    readonly content: Buffer | string;
    readonly source: string;
    readonly sourceVersion: string;
    readonly hint?: string;
  }): Promise<Evidence>;
}

export interface EvaluateCompatibilityInput {
  readonly runId: string;
  readonly targetId: string;
  readonly observations: readonly CompatibilityObservation[];
  readonly baselineDataVersion?: string | null;
  readonly recordEvidence: RecordCompatibilityEvidence;
  readonly planned?: boolean;
}

export interface EvaluateCompatibilityOutput {
  readonly results: readonly TestResult[];
  readonly coverage: readonly CoverageEntry[];
  readonly findings: readonly Finding[];
  readonly artifacts: readonly Evidence[];
}

function isNavigationOk(snapshot: PageSnapshot): boolean {
  return (
    snapshot.status !== null &&
    snapshot.status >= 200 &&
    snapshot.status < 400
  );
}

function countConsoleFailures(snapshot: PageSnapshot): number {
  const errorConsole = snapshot.consoleMessages.filter(
    (m) => m.type === 'error' && m.source !== 'scan-policy',
  ).length;
  return errorConsole + snapshot.pageErrors.length;
}

function countScanPolicyBlocks(snapshot: PageSnapshot): number {
  return snapshot.requests.filter((request) => request.blockedReason !== undefined).length;
}

function summarizeEngineDisclaimers(
  browsers: readonly BrowserName[],
): Record<string, string> {
  const notes: Record<string, string> = {
    deviceCoverage: HEADLESS_EMULATION_NOTE,
  };
  for (const browser of browsers) {
    notes[browser] = getEngineCoverageNote(browser);
  }
  return notes;
}

/**
 * Evaluates cross-browser compatibility from observed page snapshots across engines.
 * Separates cross-engine differences (advisory/manual-review) from verified defects
 * (failures reproducible across all tested engines), records Baseline data version
 * when provided, and never represents Playwright WebKit as macOS/iOS Safari or
 * emulated viewports as physical hardware coverage.
 */
export async function evaluateCompatibility(
  input: EvaluateCompatibilityInput,
): Promise<EvaluateCompatibilityOutput> {
  const {
    runId,
    targetId,
    observations,
    baselineDataVersion = null,
    recordEvidence,
    planned = true,
  } = input;

  if (observations.length === 0) {
    const fallbackEnv: Environment = {
      browser: 'chromium',
      viewport: { width: 375, height: 812 },
    };
    const reason = 'No browser observations available for compatibility evaluation';
    return {
      results: COMPAT_RULES.map((ruleId) => ({
        ruleId,
        ruleVersion: COMPAT_RULE_VERSION,
        targetId,
        outcome: 'not-tested',
        evidenceIds: [],
        reason,
      })),
      coverage: COMPAT_RULES.map((ruleId) => ({
        targetId,
        ruleId,
        environment: fallbackEnv,
        planned,
        outcome: 'not-tested',
        reason,
      })),
      findings: [],
      artifacts: [],
    };
  }

  const browsersTested = Array.from(
    new Set(observations.map((o) => o.environment.browser)),
  );
  const disclaimers = summarizeEngineDisclaimers(browsersTested);

  const summaryPayload = {
    targetId,
    baselineDataVersion,
    coverageDisclaimers: disclaimers,
    observations: observations.map((obs) => ({
      browser: obs.environment.browser,
      viewport: obs.environment.viewport,
      status: obs.snapshot.status,
      navigationOk: isNavigationOk(obs.snapshot),
      consoleErrorCount: countConsoleFailures(obs.snapshot),
      scanPolicyBlockedRequestCount: countScanPolicyBlocks(obs.snapshot),
      scanPolicyConsoleCount: obs.snapshot.consoleMessages.filter(
        (message) => message.source === 'scan-policy',
      ).length,
      measuredViewport: obs.snapshot.viewport,
      overflowCount: obs.snapshot.overflowCandidates.filter(
        (c) => c.classification === 'confirmed',
      ).length,
      environmentMetadata: obs.snapshot.environmentMetadata,
    })),
  };

  const summaryEvidence = await recordEvidence({
    kind: 'metrics',
    mime: 'application/json',
    content: JSON.stringify(summaryPayload, null, 2),
    source: 'compatibility-auditor',
    sourceVersion: COMPAT_RULE_VERSION,
    hint: 'compatibility-matrix-summary',
  });

  const results: TestResult[] = [];
  const coverage: CoverageEntry[] = [];
  const findings: Finding[] = [];
  const artifacts: Evidence[] = [summaryEvidence];

  const primaryObs = observations[0]!;
  const allObsEvidenceIds = Array.from(
    new Set([
      summaryEvidence.id,
      ...observations.flatMap((o) => o.evidenceIds),
    ]),
  );

  // 1. Comparable navigation / assertion parity across engines
  const navPassed = observations.filter((o) => isNavigationOk(o.snapshot));
  const navFailed = observations.filter((o) => !isNavigationOk(o.snapshot));

  if (navFailed.length === 0) {
    results.push({
      ruleId: COMPAT_RULE_NAVIGATION_PARITY,
      ruleVersion: COMPAT_RULE_VERSION,
      targetId,
      outcome: 'passed',
      evidenceIds: allObsEvidenceIds,
    });
    for (const obs of observations) {
      coverage.push({
        targetId: obs.targetId,
        ruleId: COMPAT_RULE_NAVIGATION_PARITY,
        environment: obs.environment,
        planned,
        outcome: 'passed',
      });
    }
  } else if (navPassed.length === 0) {
    // Failed across all tested engines -> verified defect
    const reason = `Navigation failed across all ${observations.length} tested browser environment(s)`;
    results.push({
      ruleId: COMPAT_RULE_NAVIGATION_PARITY,
      ruleVersion: COMPAT_RULE_VERSION,
      targetId,
      outcome: 'failed',
      evidenceIds: allObsEvidenceIds,
      reason,
    });
    for (const obs of observations) {
      coverage.push({
        targetId: obs.targetId,
        ruleId: COMPAT_RULE_NAVIGATION_PARITY,
        environment: obs.environment,
        planned,
        outcome: 'failed',
        reason,
      });
    }
    findings.push({
      observationId: `obs-${runId}-compat-nav-verified`,
      ruleId: COMPAT_RULE_NAVIGATION_PARITY,
      ruleVersion: COMPAT_RULE_VERSION,
      targetId,
      location: { url: navFailed[0]!.finalUrl },
      environment: navFailed[0]!.environment,
      severity: 'high',
      confidence: 'high',
      verification: 'verified',
      lifecycle: 'open',
      evidenceIds: allObsEvidenceIds,
      expected: 'Consistent HTTP 2xx/3xx navigation across all configured browser engines',
      actual: `${reason} (${disclaimers[navFailed[0]!.environment.browser] ?? navFailed[0]!.environment.browser})`,
      remediation: 'Verify route availability and response status across all target engines.',
    });
  } else {
    // Engine difference: some engines passed while others failed
    const failedEngines = Array.from(
      new Set(navFailed.map((o) => o.environment.browser)),
    ).join(', ');
    const passedEngines = Array.from(
      new Set(navPassed.map((o) => o.environment.browser)),
    ).join(', ');
    const reason = `Browser-engine navigation difference: passed on [${passedEngines}], failed on [${failedEngines}]`;
    results.push({
      ruleId: COMPAT_RULE_NAVIGATION_PARITY,
      ruleVersion: COMPAT_RULE_VERSION,
      targetId,
      outcome: 'manual-review',
      evidenceIds: allObsEvidenceIds,
      reason,
    });
    for (const obs of observations) {
      const ok = isNavigationOk(obs.snapshot);
      coverage.push({
        targetId: obs.targetId,
        ruleId: COMPAT_RULE_NAVIGATION_PARITY,
        environment: obs.environment,
        planned,
        outcome: ok ? 'passed' : 'manual-review',
        ...(ok ? {} : { reason }),
      });
    }
    findings.push({
      observationId: `obs-${runId}-compat-nav-diff`,
      ruleId: COMPAT_RULE_NAVIGATION_PARITY,
      ruleVersion: COMPAT_RULE_VERSION,
      targetId,
      location: { url: navFailed[0]!.finalUrl },
      environment: navFailed[0]!.environment,
      severity: 'medium',
      confidence: 'medium',
      verification: 'manual-review',
      lifecycle: 'open',
      evidenceIds: allObsEvidenceIds,
      expected: 'Consistent navigation outcome across all tested browser engines',
      actual: `${reason}. ${HEADLESS_EMULATION_NOTE}.`,
      remediation: 'Investigate engine-specific network, TLS, or script behavior in the failing engine.',
      manualReviewReason: reason,
    });
  }

  // 2. Console / uncaught page error evaluation
  const consoleFailed = observations.filter(
    (o) => countConsoleFailures(o.snapshot) > 0,
  );
  const incompleteLoad = observations.filter(
    (o) => o.snapshot.loadEventObserved === false,
  );
  if (consoleFailed.length === 0) {
    const blockedResources = observations.some(
      (o) => countScanPolicyBlocks(o.snapshot) > 0,
    );
    const incompleteReason = blockedResources
      ? 'The scan blocked page resources under its scope or transport policy; console coverage for those resources is incomplete'
      : 'Full load event was not observed on every page; later console or page errors may be missing';
    const incomplete = incompleteLoad.length > 0 || blockedResources;
    results.push({
      ruleId: COMPAT_RULE_CONSOLE_FAILURE,
      ruleVersion: COMPAT_RULE_VERSION,
      targetId,
      outcome: incomplete ? 'not-tested' : 'passed',
      evidenceIds: allObsEvidenceIds,
      ...(incomplete ? { reason: incompleteReason } : {}),
    });
    for (const obs of observations) {
      const incomplete = obs.snapshot.loadEventObserved === false ||
        countScanPolicyBlocks(obs.snapshot) > 0;
      coverage.push({
        targetId: obs.targetId,
        ruleId: COMPAT_RULE_CONSOLE_FAILURE,
        environment: obs.environment,
        planned,
        outcome: incomplete ? 'not-tested' : 'passed',
        ...(incomplete ? { reason: incompleteReason } : {}),
      });
    }
  } else {
    const allFailed = consoleFailed.length === observations.length;
    const failedEngines = Array.from(
      new Set(consoleFailed.map((o) => o.environment.browser)),
    ).join(', ');
    const outcome = allFailed ? 'failed' : 'manual-review';
    const pageErrorCount = consoleFailed.reduce(
      (count, obs) => count + obs.snapshot.pageErrors.length,
      0,
    );
    const consoleErrorCount = consoleFailed.reduce(
      (count, obs) =>
        count +
        obs.snapshot.consoleMessages.filter(
          (message) => message.type === 'error' && message.source !== 'scan-policy',
        )
          .length,
      0,
    );
    const scopeReason = allFailed
      ? `Console/page errors observed across all tested engines (${failedEngines})`
      : `Engine-specific console/page errors observed on [${failedEngines}]`;
    const reason = `${scopeReason}: ${pageErrorCount} uncaught page error(s), ${consoleErrorCount} console error(s). Inspect redacted navigation evidence for messages.`;

    results.push({
      ruleId: COMPAT_RULE_CONSOLE_FAILURE,
      ruleVersion: COMPAT_RULE_VERSION,
      targetId,
      outcome,
      evidenceIds: allObsEvidenceIds,
      reason,
    });
    for (const obs of observations) {
      const hasErr = countConsoleFailures(obs.snapshot) > 0;
      const incomplete = obs.snapshot.loadEventObserved === false ||
        countScanPolicyBlocks(obs.snapshot) > 0;
      coverage.push({
        targetId: obs.targetId,
        ruleId: COMPAT_RULE_CONSOLE_FAILURE,
        environment: obs.environment,
        planned,
        outcome: hasErr
          ? outcome
          : incomplete
            ? 'not-tested'
            : 'passed',
        ...(hasErr
          ? { reason }
          : incomplete
            ? { reason: 'Full load event or scan-policy-blocked resources limited console coverage' }
            : {}),
      });
    }
    findings.push({
      observationId: `obs-${runId}-compat-console`,
      ruleId: COMPAT_RULE_CONSOLE_FAILURE,
      ruleVersion: COMPAT_RULE_VERSION,
      targetId,
      location: { url: consoleFailed[0]!.finalUrl },
      environment: consoleFailed[0]!.environment,
      severity: allFailed ? 'medium' : 'low',
      confidence: allFailed ? 'high' : 'medium',
      verification: allFailed ? 'verified' : 'manual-review',
      lifecycle: 'open',
      evidenceIds: allObsEvidenceIds,
      expected: 'Zero uncaught page errors or console errors across tested engines',
      actual: reason,
      remediation: 'Inspect console/page error telemetry and fix engine-specific or global runtime errors.',
      ...(allFailed ? {} : { manualReviewReason: reason }),
    });
  }

  // 3. Rendering advisory (cross-engine layout/overflow comparison by viewport)
  const byViewport = new Map<string, CompatibilityObservation[]>();
  for (const obs of observations) {
    const key = `${obs.environment.viewport.width}x${obs.environment.viewport.height}`;
    const list = byViewport.get(key) ?? [];
    list.push(obs);
    byViewport.set(key, list);
  }

  const renderingDiffReasons: string[] = [];
  for (const [vpKey, group] of byViewport.entries()) {
    const overflowStates = group.map((g) => ({
      browser: g.environment.browser,
      hasOverflow:
        g.snapshot.viewport.scrollWidth > g.snapshot.viewport.clientWidth + 2,
      scrollWidth: g.snapshot.viewport.scrollWidth,
    }));
    const anyOverflow = overflowStates.some((s) => s.hasOverflow);
    const allOverflow = overflowStates.every((s) => s.hasOverflow);
    if (anyOverflow && !allOverflow) {
      const engines = overflowStates
        .filter((s) => s.hasOverflow)
        .map((s) => `${s.browser}(${s.scrollWidth}px)`)
        .join(', ');
      renderingDiffReasons.push(
        `Viewport ${vpKey}: horizontal overflow only in ${engines}`,
      );
    }
  }

  if (renderingDiffReasons.length === 0) {
    const incompleteReason =
      'Full load event was not observed on every page; final layout may differ';
    results.push({
      ruleId: COMPAT_RULE_RENDERING_ADVISORY,
      ruleVersion: COMPAT_RULE_VERSION,
      targetId,
      outcome: incompleteLoad.length > 0 ? 'not-tested' : 'passed',
      evidenceIds: allObsEvidenceIds,
      ...(incompleteLoad.length > 0 ? { reason: incompleteReason } : {}),
    });
    for (const obs of observations) {
      const incomplete = obs.snapshot.loadEventObserved === false;
      coverage.push({
        targetId: obs.targetId,
        ruleId: COMPAT_RULE_RENDERING_ADVISORY,
        environment: obs.environment,
        planned,
        outcome: incomplete ? 'not-tested' : 'passed',
        ...(incomplete ? { reason: incompleteReason } : {}),
      });
    }
  } else {
    const reason = `Cross-engine rendering advisory (${HEADLESS_EMULATION_NOTE}): ${renderingDiffReasons.join('; ')}`;
    results.push({
      ruleId: COMPAT_RULE_RENDERING_ADVISORY,
      ruleVersion: COMPAT_RULE_VERSION,
      targetId,
      outcome: 'manual-review',
      evidenceIds: allObsEvidenceIds,
      reason,
    });
    for (const obs of observations) {
      coverage.push({
        targetId: obs.targetId,
        ruleId: COMPAT_RULE_RENDERING_ADVISORY,
        environment: obs.environment,
        planned,
        outcome: 'manual-review',
        reason,
      });
    }
    findings.push({
      observationId: `obs-${runId}-compat-render-advisory`,
      ruleId: COMPAT_RULE_RENDERING_ADVISORY,
      ruleVersion: COMPAT_RULE_VERSION,
      targetId,
      location: { url: primaryObs.finalUrl },
      environment: primaryObs.environment,
      severity: 'info',
      confidence: 'low',
      verification: 'manual-review',
      lifecycle: 'open',
      evidenceIds: allObsEvidenceIds,
      expected: 'Consistent layout geometry across tested browser engines',
      actual: reason,
      remediation: 'Review CSS layout and box-sizing in the diverging browser engine.',
      manualReviewReason: reason,
    });
  }

  return {
    results,
    coverage,
    findings,
    artifacts,
  };
}
