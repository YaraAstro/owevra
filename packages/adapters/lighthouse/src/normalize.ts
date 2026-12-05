import { z } from 'zod';
import type {
  CoverageEntry,
  Environment,
  Finding,
  TestResult,
} from '@owerva/schema';

export const LIGHTHOUSE_ADAPTER_VERSION = '1.0.0';

const LhAuditSchema = z
  .object({
    id: z.string().min(1),
    title: z.string().optional(),
    description: z.string().optional(),
    score: z.number().nullable().optional(),
    scoreDisplayMode: z.string().optional(),
    numericValue: z.number().optional(),
    numericUnit: z.string().optional(),
    displayValue: z.string().optional(),
    errorMessage: z.string().optional(),
  })
  .passthrough();

export const RawLighthouseLhrSchema = z
  .object({
    lighthouseVersion: z.string().min(1),
    requestedUrl: z.string().optional(),
    finalDisplayedUrl: z.string().optional(),
    finalUrl: z.string().optional(),
    userAgent: z.string().optional(),
    fetchTime: z.string().optional(),
    configSettings: z
      .object({
        formFactor: z.string().optional(),
        throttlingMethod: z.string().optional(),
        disableStorageReset: z.boolean().optional(),
      })
      .passthrough()
      .optional(),
    categories: z
      .record(
        z.string(),
        z
          .object({
            id: z.string().optional(),
            score: z.number().nullable().optional(),
          })
          .passthrough(),
      )
      .optional(),
    audits: z.record(z.string(), LhAuditSchema),
  })
  .passthrough();

export type RawLighthouseLhr = z.infer<typeof RawLighthouseLhrSchema>;

export interface LabMetricSummary {
  readonly id: string;
  readonly ruleId: string;
  readonly valueMsOrUnit?: number;
  readonly unit?: string;
  readonly score?: number | null;
  readonly scoreDisplayMode?: string;
}

export interface LabProvenance {
  readonly lighthouseVersion: string;
  readonly userAgent?: string;
  readonly formFactor?: string;
  readonly throttlingMethod?: string;
  readonly disableStorageReset?: boolean;
  readonly performanceScore?: number | null;
  readonly measurementNote: string;
}

export interface NormalizeLighthouseInput {
  readonly runId: string;
  readonly targetId: string;
  readonly url: string;
  readonly environment: Environment;
  readonly evidenceIds: readonly string[];
  readonly rawLhr: unknown;
  readonly planned?: boolean;
  readonly unavailableMetrics?: Readonly<Record<string, string>>;
  readonly measurementContext?: string;
}

export interface NormalizedLighthouseOutput {
  readonly provenance: LabProvenance;
  readonly metrics: Readonly<Record<string, LabMetricSummary>>;
  readonly results: readonly TestResult[];
  readonly findings: readonly Finding[];
  readonly coverage: readonly CoverageEntry[];
}

interface MetricSpec {
  readonly lhId: string;
  readonly ruleId: string;
  readonly label: string;
  readonly threshold: number;
  readonly unit: string;
  readonly remediation: string;
}

const TRACKED_METRICS: readonly MetricSpec[] = [
  {
    lhId: 'largest-contentful-paint',
    ruleId: 'OWERVA-PERF-LCP',
    label: 'Largest Contentful Paint (lab)',
    threshold: 2500,
    unit: 'ms',
    remediation: 'Optimize hero image/font loading and reduce server response latency.',
  },
  {
    lhId: 'cumulative-layout-shift',
    ruleId: 'OWERVA-PERF-CLS',
    label: 'Cumulative Layout Shift (lab)',
    threshold: 0.1,
    unit: 'unitless',
    remediation: 'Reserve explicit dimensions for images, embeds, and dynamic containers.',
  },
  {
    lhId: 'first-contentful-paint',
    ruleId: 'OWERVA-PERF-FCP',
    label: 'First Contentful Paint (lab)',
    threshold: 1800,
    unit: 'ms',
    remediation: 'Eliminate render-blocking scripts/stylesheets and inline critical CSS.',
  },
  {
    lhId: 'total-blocking-time',
    ruleId: 'OWERVA-PERF-TBT',
    label: 'Total Blocking Time (lab proxy, distinct from field INP)',
    threshold: 200,
    unit: 'ms',
    remediation: 'Break up long main-thread tasks and defer non-critical JavaScript.',
  },
  {
    lhId: 'server-response-time',
    ruleId: 'OWERVA-PERF-TTFB',
    label: 'Time to First Byte / Server Response Time (lab)',
    threshold: 600,
    unit: 'ms',
    remediation: 'Improve backend response time, caching, and edge delivery.',
  },
];

export function computeMedianAndSpread(values: readonly number[]): {
  readonly median: number;
  readonly min: number;
  readonly max: number;
  readonly spread: number;
} {
  if (values.length === 0) {
    return { median: 0, min: 0, max: 0, spread: 0 };
  }
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const median =
    sorted.length % 2 === 0
      ? (sorted[mid - 1]! + sorted[mid]!) / 2
      : sorted[mid]!;
  const min = sorted[0]!;
  const max = sorted[sorted.length - 1]!;
  return { median, min, max, spread: max - min };
}

/**
 * Validates and normalizes a raw Lighthouse LHR into Owerva schema contracts.
 * Keeps raw LHR provenance separate from findings and never converts TBT to field INP.
 */
export function normalizeLighthouseLhr(
  input: NormalizeLighthouseInput,
): NormalizedLighthouseOutput {
  const lhr = RawLighthouseLhrSchema.parse(input.rawLhr);
  const lhVersion = lhr.lighthouseVersion;
  const planned = input.planned ?? true;

  const provenance: LabProvenance = {
    lighthouseVersion: lhVersion,
    ...(lhr.userAgent !== undefined ? { userAgent: lhr.userAgent } : {}),
    ...(lhr.configSettings?.formFactor !== undefined
      ? { formFactor: lhr.configSettings.formFactor }
      : {}),
    ...(lhr.configSettings?.throttlingMethod !== undefined
      ? { throttlingMethod: lhr.configSettings.throttlingMethod }
      : {}),
    ...(lhr.configSettings?.disableStorageReset !== undefined
      ? { disableStorageReset: lhr.configSettings.disableStorageReset }
      : {}),
    ...(lhr.categories?.performance?.score !== undefined
      ? { performanceScore: lhr.categories.performance.score }
      : {}),
    measurementNote:
      `Synthetic lab measurement; TBT is a lab main-thread blocking metric and is not converted to field INP.${input.measurementContext ? ` ${input.measurementContext}` : ''}`,
  };

  const results: TestResult[] = [];
  const findings: Finding[] = [];
  const coverage: CoverageEntry[] = [];
  const metrics: Record<string, LabMetricSummary> = {};

  for (const spec of TRACKED_METRICS) {
    const unavailableReason = input.unavailableMetrics?.[spec.lhId];
    if (unavailableReason) {
      results.push({
        ruleId: spec.ruleId,
        ruleVersion: lhVersion,
        targetId: input.targetId,
        outcome: 'not-tested',
        evidenceIds: [...input.evidenceIds],
        reason: unavailableReason,
      });
      coverage.push({
        targetId: input.targetId,
        ruleId: spec.ruleId,
        environment: input.environment,
        planned: false,
        outcome: 'not-tested',
        reason: unavailableReason,
      });
      continue;
    }
    const audit = lhr.audits[spec.lhId];
    if (!audit) {
      const reason = `Lighthouse audit '${spec.lhId}' was not present in LHR`;
      results.push({
        ruleId: spec.ruleId,
        ruleVersion: lhVersion,
        targetId: input.targetId,
        outcome: 'not-tested',
        evidenceIds: [...input.evidenceIds],
        reason,
      });
      coverage.push({
        targetId: input.targetId,
        ruleId: spec.ruleId,
        environment: input.environment,
        planned: false,
        outcome: 'not-tested',
        reason,
      });
      continue;
    }

    if (
      audit.scoreDisplayMode === 'notApplicable' ||
      audit.scoreDisplayMode === 'informative' ||
      audit.scoreDisplayMode === 'metricSavings'
    ) {
      const reason = `Lighthouse audit '${spec.lhId}' marked '${audit.scoreDisplayMode}'`;
      results.push({
        ruleId: spec.ruleId,
        ruleVersion: lhVersion,
        targetId: input.targetId,
        outcome: 'not-tested',
        evidenceIds: [...input.evidenceIds],
        reason,
      });
      coverage.push({
        targetId: input.targetId,
        ruleId: spec.ruleId,
        environment: input.environment,
        planned: false,
        outcome: 'not-tested',
        reason,
      });
      continue;
    }

    if (audit.scoreDisplayMode === 'error' || audit.errorMessage) {
      const reason = audit.errorMessage ?? `Lighthouse audit '${spec.lhId}' errored`;
      results.push({
        ruleId: spec.ruleId,
        ruleVersion: lhVersion,
        targetId: input.targetId,
        outcome: 'scanner-error',
        evidenceIds: [...input.evidenceIds],
        reason,
      });
      coverage.push({
        targetId: input.targetId,
        ruleId: spec.ruleId,
        environment: input.environment,
        planned,
        outcome: 'scanner-error',
        reason,
      });
      continue;
    }

    const numericValue = audit.numericValue;
    if (numericValue === undefined || !Number.isFinite(numericValue)) {
      const reason = `Lighthouse audit '${spec.lhId}' missing numericValue`;
      results.push({
        ruleId: spec.ruleId,
        ruleVersion: lhVersion,
        targetId: input.targetId,
        outcome: 'not-tested',
        evidenceIds: [...input.evidenceIds],
        reason,
      });
      coverage.push({
        targetId: input.targetId,
        ruleId: spec.ruleId,
        environment: input.environment,
        planned: false,
        outcome: 'not-tested',
        reason,
      });
      continue;
    }

    metrics[spec.lhId] = {
      id: spec.lhId,
      ruleId: spec.ruleId,
      valueMsOrUnit: numericValue,
      unit: audit.numericUnit ?? spec.unit,
      score: audit.score ?? null,
      ...(audit.scoreDisplayMode !== undefined
        ? { scoreDisplayMode: audit.scoreDisplayMode }
        : {}),
    };

    const withinBudget = numericValue <= spec.threshold;
    if (withinBudget) {
      results.push({
        ruleId: spec.ruleId,
        ruleVersion: lhVersion,
        targetId: input.targetId,
        outcome: 'passed',
        evidenceIds: [...input.evidenceIds],
        ...(input.measurementContext ? { reason: input.measurementContext } : {}),
      });
      coverage.push({
        targetId: input.targetId,
        ruleId: spec.ruleId,
        environment: input.environment,
        planned,
        outcome: 'passed',
        ...(input.measurementContext ? { reason: input.measurementContext } : {}),
      });
    } else {
      const rounded = Math.round(numericValue * 100) / 100;
      const reason = `${spec.label} measured ${rounded}${spec.unit} (exceeds lab threshold ${spec.threshold}${spec.unit})${input.measurementContext ? `; ${input.measurementContext}` : ''}`;
      results.push({
        ruleId: spec.ruleId,
        ruleVersion: lhVersion,
        targetId: input.targetId,
        outcome: 'failed',
        evidenceIds: [...input.evidenceIds],
        reason,
      });
      coverage.push({
        targetId: input.targetId,
        ruleId: spec.ruleId,
        environment: input.environment,
        planned,
        outcome: 'failed',
        reason,
      });
      findings.push({
        observationId: `obs-${input.runId}-lh-${spec.lhId}`,
        ruleId: spec.ruleId,
        ruleVersion: lhVersion,
        targetId: input.targetId,
        location: { url: input.url },
        environment: input.environment,
        severity: numericValue > spec.threshold * 2 ? 'high' : 'medium',
        confidence: 'medium',
        verification: input.evidenceIds.length > 0 ? 'verified' : 'unverified',
        lifecycle: 'open',
        evidenceIds: [...input.evidenceIds],
        expected: `${spec.label} <= ${spec.threshold}${spec.unit}`,
        actual: reason,
        remediation: spec.remediation,
      });
    }
  }

  return {
    provenance,
    metrics,
    results,
    findings,
    coverage,
  };
}
