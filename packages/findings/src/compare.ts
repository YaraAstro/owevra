import type {
  AuditResult,
  AuditRun,
  BrowserName,
  Finding,
  Severity,
  Viewport,
} from '@owerva/schema';
import {
  computeFindingFingerprint,
  normalizeTargetForFingerprint,
} from './fingerprint.js';

export type ComparisonCategory =
  | 'new'
  | 'persisting'
  | 'resolved'
  | 'worsened'
  | 'suppressed'
  | 'incomparable';

export interface RunComparableSettings {
  readonly browsers?: readonly BrowserName[];
  readonly viewports?: readonly Viewport[];
  readonly scale?: number;
  readonly locale?: string;
  readonly timezoneId?: string;
}

export interface VisualComparisonScreenshots {
  readonly before?: string;
  readonly after?: string;
  readonly diff?: string;
}

export interface VisualComparisonCoverage {
  readonly totalPixels: number;
  readonly maskedPixels: number;
  readonly comparablePixels: number;
  readonly changedPixels: number;
}

export interface VisualComparisonEntry {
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
  readonly screenshots: VisualComparisonScreenshots;
  readonly comparableSettings: {
    readonly browser: BrowserName;
    readonly browserVersion?: string;
    readonly viewport: Viewport;
    readonly scale: number;
    readonly locale: string;
    readonly timezoneId: string;
  };
  readonly coverage?: VisualComparisonCoverage;
}

export interface RunCoverageComparisonSummary {
  readonly baselineCount: number;
  readonly latestCount: number;
  readonly passed: number;
  readonly failed: number;
  readonly manualReview: number;
  readonly notTested: number;
  readonly scannerError: number;
}

export interface RunComparisonMetadata {
  readonly runId: string;
  readonly toolVersion?: string;
  readonly configDigest?: string;
  readonly state?: AuditRun['state'];
  readonly settings?: RunComparableSettings;
}

export interface SuppressionEntry {
  readonly fingerprint: string;
  readonly reason: string;
  readonly expiresAt?: string;
}

export interface ComparedFindingItem {
  readonly fingerprint: string;
  readonly category: ComparisonCategory;
  readonly ruleId: string;
  readonly targetId: string;
  readonly baseline?: Finding;
  readonly latest?: Finding;
  readonly reason: string;
}

export interface ComparisonReport {
  readonly baselineRunId: string;
  readonly latestRunId: string;
  readonly comparable: boolean;
  readonly incomparabilityReasons: readonly string[];
  readonly counts: Readonly<Record<ComparisonCategory, number>>;
  readonly items: readonly ComparedFindingItem[];
  readonly coverage: RunCoverageComparisonSummary;
  readonly comparableSettings?: {
    readonly baseline?: RunComparableSettings;
    readonly latest?: RunComparableSettings;
  };
  readonly visualComparisons?: readonly VisualComparisonEntry[];
}

export interface CompareRunsInput {
  readonly baseline: AuditResult;
  readonly latest: AuditResult;
  readonly baselineMeta?: RunComparisonMetadata;
  readonly latestMeta?: RunComparisonMetadata;
  readonly suppressions?: readonly SuppressionEntry[];
  readonly visualComparisons?: readonly VisualComparisonEntry[];
  readonly now?: Date;
}

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function isScopeFailureRule(ruleId: string): boolean {
  return ruleId.startsWith('scope.') || ruleId.startsWith('navigation.scope');
}

function isSuppressionActive(
  sup: SuppressionEntry | undefined,
  ruleId: string,
  nowMs: number,
): boolean {
  if (!sup || isScopeFailureRule(ruleId)) {
    return false;
  }
  if (!sup.expiresAt) {
    return true;
  }
  const expiryMs = Date.parse(sup.expiresAt);
  if (!Number.isFinite(expiryMs)) {
    return false;
  }
  return expiryMs > nowMs;
}

function didRulePassInLatest(latest: AuditResult, baselineFinding: Finding): boolean {
  const baseTarget = normalizeTargetForFingerprint(baselineFinding.targetId);
  const matchingCoverage = latest.coverage.filter(
    (c) =>
      c.ruleId === baselineFinding.ruleId &&
      normalizeTargetForFingerprint(c.targetId) === baseTarget &&
      c.environment.browser === baselineFinding.environment.browser &&
      c.environment.viewport.width === baselineFinding.environment.viewport.width &&
      c.environment.viewport.height === baselineFinding.environment.viewport.height,
  );

  if (matchingCoverage.length > 0) {
    return matchingCoverage.every((c) => c.outcome === 'passed');
  }

  const matchingResults = latest.results.filter(
    (r) =>
      r.ruleId === baselineFinding.ruleId &&
      normalizeTargetForFingerprint(r.targetId) === baseTarget,
  );
  return (
    matchingResults.length > 0 &&
    matchingResults.every((r) => r.outcome === 'passed')
  );
}

/**
 * Compares two AuditResult runs using stable finding fingerprints and coverage verification.
 * A baseline finding is marked 'resolved' ONLY if the matching rule ran and passed in latest.
 */
export function compareRuns(input: CompareRunsInput): ComparisonReport {
  const {
    baseline,
    latest,
    baselineMeta,
    latestMeta,
    suppressions = [],
    visualComparisons,
    now = new Date(),
  } = input;

  const nowMs = now.getTime();
  const incomparabilityReasons: string[] = [];

  if (
    baselineMeta?.toolVersion &&
    latestMeta?.toolVersion &&
    baselineMeta.toolVersion !== latestMeta.toolVersion
  ) {
    incomparabilityReasons.push(
      `Tool version changed (${baselineMeta.toolVersion} -> ${latestMeta.toolVersion})`,
    );
  }
  if (
    baselineMeta?.configDigest &&
    latestMeta?.configDigest &&
    baselineMeta.configDigest !== latestMeta.configDigest
  ) {
    incomparabilityReasons.push(
      `Configuration digest changed (${baselineMeta.configDigest.slice(0, 12)} -> ${latestMeta.configDigest.slice(0, 12)})`,
    );
  }
  if (
    latestMeta?.state === 'failed' ||
    latestMeta?.state === 'partial' ||
    latestMeta?.state === 'cancelled'
  ) {
    incomparabilityReasons.push(
      `Latest run ended in incomplete state '${latestMeta.state}'`,
    );
  }
  if (baselineMeta?.settings && latestMeta?.settings) {
    const b = baselineMeta.settings;
    const l = latestMeta.settings;
    if (b.scale !== undefined && l.scale !== undefined && b.scale !== l.scale) {
      incomparabilityReasons.push(`Scale changed (${b.scale} -> ${l.scale})`);
    }
    if (b.locale && l.locale && b.locale !== l.locale) {
      incomparabilityReasons.push(`Locale changed (${b.locale} -> ${l.locale})`);
    }
    if (b.timezoneId && l.timezoneId && b.timezoneId !== l.timezoneId) {
      incomparabilityReasons.push(
        `Timezone changed (${b.timezoneId} -> ${l.timezoneId})`,
      );
    }
    if (
      b.viewports &&
      l.viewports &&
      JSON.stringify(b.viewports) !== JSON.stringify(l.viewports)
    ) {
      incomparabilityReasons.push('Viewport dimensions changed between runs');
    }
  }
  if (visualComparisons) {
    for (const vc of visualComparisons) {
      if (!vc.comparable) {
        for (const reason of vc.incomparabilityReasons) {
          incomparabilityReasons.push(
            `Visual [${vc.scenario}/${vc.state}]: ${reason}`,
          );
        }
      }
    }
  }

  const suppressionByFp = new Map<string, SuppressionEntry>();
  for (const sup of suppressions) {
    suppressionByFp.set(sup.fingerprint, sup);
  }

  const baselineMap = new Map<string, Finding>();
  for (const f of baseline.findings) {
    const fp = computeFindingFingerprint(f);
    if (!baselineMap.has(fp)) {
      baselineMap.set(fp, f);
    }
  }

  const latestMap = new Map<string, Finding>();
  for (const f of latest.findings) {
    const fp = computeFindingFingerprint(f);
    if (!latestMap.has(fp)) {
      latestMap.set(fp, f);
    }
  }

  const items: ComparedFindingItem[] = [];
  const counts: Record<ComparisonCategory, number> = {
    new: 0,
    persisting: 0,
    resolved: 0,
    worsened: 0,
    suppressed: 0,
    incomparable: 0,
  };

  // Evaluate findings present in latest
  for (const [fp, latestFinding] of latestMap.entries()) {
    const baseFinding = baselineMap.get(fp);
    const sup = suppressionByFp.get(fp);
    if (isSuppressionActive(sup, latestFinding.ruleId, nowMs)) {
      counts.suppressed += 1;
      items.push({
        fingerprint: fp,
        category: 'suppressed',
        ruleId: latestFinding.ruleId,
        targetId: latestFinding.targetId,
        ...(baseFinding ? { baseline: baseFinding } : {}),
        latest: latestFinding,
        reason: `Suppressed: ${sup!.reason}`,
      });
      continue;
    }

    if (incomparabilityReasons.length > 0) {
      counts.incomparable += 1;
      items.push({
        fingerprint: fp,
        category: 'incomparable',
        ruleId: latestFinding.ruleId,
        targetId: latestFinding.targetId,
        ...(baseFinding ? { baseline: baseFinding } : {}),
        latest: latestFinding,
        reason: `Run settings or state differ: ${incomparabilityReasons.join('; ')}`,
      });
      continue;
    }

    if (!baseFinding) {
      counts.new += 1;
      items.push({
        fingerprint: fp,
        category: 'new',
        ruleId: latestFinding.ruleId,
        targetId: latestFinding.targetId,
        latest: latestFinding,
        reason: 'New finding not present in baseline run',
      });
      continue;
    }

    if (SEVERITY_RANK[latestFinding.severity] > SEVERITY_RANK[baseFinding.severity]) {
      counts.worsened += 1;
      items.push({
        fingerprint: fp,
        category: 'worsened',
        ruleId: latestFinding.ruleId,
        targetId: latestFinding.targetId,
        baseline: baseFinding,
        latest: latestFinding,
        reason: `Severity worsened (${baseFinding.severity} -> ${latestFinding.severity})`,
      });
    } else {
      counts.persisting += 1;
      items.push({
        fingerprint: fp,
        category: 'persisting',
        ruleId: latestFinding.ruleId,
        targetId: latestFinding.targetId,
        baseline: baseFinding,
        latest: latestFinding,
        reason: 'Finding persisted from baseline run',
      });
    }
  }

  // Evaluate baseline findings absent from latest
  for (const [fp, baseFinding] of baselineMap.entries()) {
    if (latestMap.has(fp)) continue;

    const rulePassed = didRulePassInLatest(latest, baseFinding);
    const methodologyMismatch =
      baselineMeta?.configDigest !== undefined &&
      latestMeta?.configDigest !== undefined &&
      baselineMeta.configDigest !== latestMeta.configDigest;

    if (rulePassed && !methodologyMismatch) {
      counts.resolved += 1;
      items.push({
        fingerprint: fp,
        category: 'resolved',
        ruleId: baseFinding.ruleId,
        targetId: baseFinding.targetId,
        baseline: baseFinding,
        reason: 'Matching rule executed and passed on equivalent target/environment',
      });
    } else {
      counts.incomparable += 1;
      items.push({
        fingerprint: fp,
        category: 'incomparable',
        ruleId: baseFinding.ruleId,
        targetId: baseFinding.targetId,
        baseline: baseFinding,
        reason: methodologyMismatch
          ? 'Cannot resolve finding across changed configuration/methodology'
          : 'Matching rule did not run and pass in latest run (scanner failure or missing coverage)',
      });
    }
  }

  const coverageSummary: RunCoverageComparisonSummary = {
    baselineCount: baseline.coverage.length,
    latestCount: latest.coverage.length,
    passed: latest.coverage.filter((c) => c.outcome === 'passed').length,
    failed: latest.coverage.filter((c) => c.outcome === 'failed').length,
    manualReview: latest.coverage.filter((c) => c.outcome === 'manual-review')
      .length,
    notTested: latest.coverage.filter((c) => c.outcome === 'not-tested').length,
    scannerError: latest.coverage.filter((c) => c.outcome === 'scanner-error')
      .length,
  };

  return {
    baselineRunId: baseline.runId,
    latestRunId: latest.runId,
    comparable: incomparabilityReasons.length === 0,
    incomparabilityReasons,
    counts,
    items,
    coverage: coverageSummary,
    ...(baselineMeta?.settings || latestMeta?.settings
      ? {
          comparableSettings: {
            ...(baselineMeta?.settings
              ? { baseline: baselineMeta.settings }
              : {}),
            ...(latestMeta?.settings ? { latest: latestMeta.settings } : {}),
          },
        }
      : {}),
    ...(visualComparisons ? { visualComparisons } : {}),
  };
}
