import type {
  BrowserName,
  CoverageEntry,
  Environment,
  Evidence,
  Finding,
  TestResult,
} from '@owerva/schema';
import { features } from 'web-features';
import {
  COMPAT_RULE_VERSION,
  type CompatibilityObservation,
  type RecordCompatibilityEvidence,
} from './compatibility.js';

export const WEB_FEATURES_DATASET_VERSION = '3.48.0';
export const COMPAT_RULE_WEB_FEATURES = 'OWERVA-COMPAT-WEB-FEATURES';

export interface ObservedWebFeature {
  readonly featureId: string;
  readonly source: 'css-rule' | 'dom-api' | 'declared';
  readonly detail: string;
}

export interface TargetBrowserPolicy {
  readonly browsers: readonly BrowserName[];
  readonly minVersions?: Partial<Record<BrowserName, string>>;
  readonly requireBaseline?: boolean;
}

export interface EvaluateWebFeaturesInput {
  readonly runId: string;
  readonly targetId: string;
  readonly observedFeatures: readonly ObservedWebFeature[];
  readonly targetPolicy: TargetBrowserPolicy;
  readonly observations: readonly CompatibilityObservation[];
  readonly recordEvidence: RecordCompatibilityEvidence;
  readonly planned?: boolean;
}

export interface WebFeatureAdvisoryEntry {
  readonly featureId: string;
  readonly name: string;
  readonly baseline: 'high' | 'low' | false | undefined;
  readonly unsupportedBrowsers: readonly BrowserName[];
  readonly corroboratedByFailure: boolean;
  readonly source: ObservedWebFeature['source'];
  readonly detail: string;
}

export interface EvaluateWebFeaturesOutput {
  readonly datasetVersion: string;
  readonly advisories: readonly WebFeatureAdvisoryEntry[];
  readonly results: readonly TestResult[];
  readonly coverage: readonly CoverageEntry[];
  readonly findings: readonly Finding[];
  readonly artifacts: readonly Evidence[];
}

function toWebFeatureBrowserKey(
  browser: BrowserName,
): 'chrome' | 'firefox' | 'safari' {
  switch (browser) {
    case 'chromium':
      return 'chrome';
    case 'firefox':
      return 'firefox';
    case 'webkit':
      return 'safari';
  }
}

function compareNumericVersions(a: string, b: string): number {
  const pa = a.split('.').map((n) => Number.parseInt(n, 10) || 0);
  const pb = b.split('.').map((n) => Number.parseInt(n, 10) || 0);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i += 1) {
    const va = pa[i] ?? 0;
    const vb = pb[i] ?? 0;
    if (va !== vb) return va - vb;
  }
  return 0;
}

/**
 * Evaluates explicit observed web feature usage against pinned web-features data
 * and target-browser policy. Never guesses features from minified code.
 */
export async function evaluateWebFeaturesAdvisory(
  input: EvaluateWebFeaturesInput,
): Promise<EvaluateWebFeaturesOutput> {
  const planned = input.planned ?? true;
  const primaryEnv: Environment = input.observations[0]?.environment ?? {
    browser: input.targetPolicy.browsers[0] ?? 'chromium',
    viewport: { width: 1280, height: 720 },
  };

  const advisories: WebFeatureAdvisoryEntry[] = [];
  const unknownFeatureIds: string[] = [];
  for (const obsFeature of input.observedFeatures) {
    const entry = (features as Record<string, {
      name?: string;
      status?: {
        baseline?: 'high' | 'low' | false;
        support?: Record<string, string | undefined>;
      };
    }>)[obsFeature.featureId];
    if (!entry) {
      unknownFeatureIds.push(obsFeature.featureId);
      continue;
    }

    const baseline = entry.status?.baseline;
    const support = entry.status?.support ?? {};
    const unsupportedBrowsers: BrowserName[] = [];

    for (const browser of input.targetPolicy.browsers) {
      const wfKey = toWebFeatureBrowserKey(browser);
      const supportedSince = support[wfKey];
      if (!supportedSince) {
        unsupportedBrowsers.push(browser);
        continue;
      }
      const minPolicy = input.targetPolicy.minVersions?.[browser];
      if (minPolicy && compareNumericVersions(supportedSince, minPolicy) > 0) {
        unsupportedBrowsers.push(browser);
      }
    }

    const failsBaseline = input.targetPolicy.requireBaseline === true && baseline === false;
    if (unsupportedBrowsers.length > 0 || failsBaseline) {
      // A generic page or console error cannot establish that this feature caused it.
      const corroboratedByFailure = false;
      advisories.push({
        featureId: obsFeature.featureId,
        name: entry.name ?? obsFeature.featureId,
        baseline,
        unsupportedBrowsers,
        corroboratedByFailure,
        source: obsFeature.source,
        detail: obsFeature.detail,
      });
    }
  }

  const evidence = await input.recordEvidence({
    kind: 'metrics',
    mime: 'application/json',
    content: JSON.stringify(
      {
        datasetPackage: 'web-features',
        datasetVersion: WEB_FEATURES_DATASET_VERSION,
        targetPolicy: input.targetPolicy,
        observedFeatures: input.observedFeatures,
        unknownFeatureIds,
        advisories,
      },
      null,
      2,
    ),
    source: '@owerva/auditor-compatibility',
    sourceVersion: COMPAT_RULE_VERSION,
    hint: 'web-features-advisory',
  });

  if (input.observedFeatures.length === 0 || unknownFeatureIds.length > 0) {
    const reason = input.observedFeatures.length === 0
      ? 'No web feature IDs were supplied; feature support was not evaluated'
      : `Unknown web feature ID(s): ${unknownFeatureIds.join(', ')}`;
    return {
      datasetVersion: WEB_FEATURES_DATASET_VERSION,
      advisories,
      results: [{
        ruleId: COMPAT_RULE_WEB_FEATURES,
        ruleVersion: COMPAT_RULE_VERSION,
        targetId: input.targetId,
        outcome: 'not-tested',
        evidenceIds: [evidence.id],
        reason,
      }],
      coverage: [{
        targetId: input.targetId,
        ruleId: COMPAT_RULE_WEB_FEATURES,
        environment: primaryEnv,
        planned,
        outcome: 'not-tested',
        reason,
      }],
      findings: [],
      artifacts: [evidence],
    };
  }

  if (advisories.length === 0) {
    const reason = input.observedFeatures.every((feature) => feature.source === 'declared')
      ? 'Declared feature IDs meet the supplied browser policy; undeclared usage was not assessed'
      : undefined;
    return {
      datasetVersion: WEB_FEATURES_DATASET_VERSION,
      advisories,
      results: [
        {
          ruleId: COMPAT_RULE_WEB_FEATURES,
          ruleVersion: COMPAT_RULE_VERSION,
          targetId: input.targetId,
          outcome: 'passed',
          evidenceIds: [evidence.id],
          ...(reason ? { reason } : {}),
        },
      ],
      coverage: [
        {
          targetId: input.targetId,
          ruleId: COMPAT_RULE_WEB_FEATURES,
          environment: primaryEnv,
          planned,
          outcome: 'passed',
          ...(reason ? { reason } : {}),
        },
      ],
      findings: [],
      artifacts: [evidence],
    };
  }

  const first = advisories[0]!;
  const anyCorroborated = advisories.some((a) => a.corroboratedByFailure);
  const sourceVerb = first.source === 'declared' ? 'declared' : 'observed';
  const reason = `web-features@${WEB_FEATURES_DATASET_VERSION}: ${sourceVerb} '${first.featureId}' (${first.name}, baseline=${String(first.baseline)}) has limited/missing support for [${first.unsupportedBrowsers.join(', ') || 'baseline policy'}]; corroboratedByFailure=${String(anyCorroborated)}`;

  return {
    datasetVersion: WEB_FEATURES_DATASET_VERSION,
    advisories,
    results: [
      {
        ruleId: COMPAT_RULE_WEB_FEATURES,
        ruleVersion: COMPAT_RULE_VERSION,
        targetId: input.targetId,
        outcome: 'manual-review',
        evidenceIds: [evidence.id],
        reason,
      },
    ],
    coverage: [
      {
        targetId: input.targetId,
        ruleId: COMPAT_RULE_WEB_FEATURES,
        environment: primaryEnv,
        planned,
        outcome: 'manual-review',
        reason,
      },
    ],
    findings: [
      {
        observationId: `obs-${input.runId}-compat-web-features`,
        ruleId: COMPAT_RULE_WEB_FEATURES,
        ruleVersion: COMPAT_RULE_VERSION,
        targetId: input.targetId,
        location: { url: input.targetId },
        environment: primaryEnv,
        severity: anyCorroborated ? 'medium' : 'info',
        confidence: anyCorroborated ? 'high' : 'medium',
        verification: 'manual-review',
        lifecycle: 'open',
        evidenceIds: [evidence.id],
        expected: `Observed web features satisfy target-browser policy (web-features@${WEB_FEATURES_DATASET_VERSION})`,
        actual: reason,
        remediation:
          'Provide progressive enhancement/fallback or adjust target browser policy.',
        manualReviewReason: reason,
      },
    ],
    artifacts: [evidence],
  };
}
