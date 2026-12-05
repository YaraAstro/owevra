import {
  buildBrowserMatrix,
  LIVE_CLOCK_SETTINGS,
  type BrowserMatrixPlan,
  type MatrixRuleSpec,
} from '@owerva/browser';
import type {
  AuditConfig,
  AuditRun,
  CoverageEntry,
  Viewport,
} from '@owerva/schema';
import type { Auditor, AuditorContext, PlannedCheck } from './auditor.js';
import {
  createAccessibilityAuditor,
  createCompatibilityAuditor,
  createDiscoverabilityAuditor,
  createPerformanceAuditor,
  createResponsiveAuditor,
  createSecurityAuditor,
  createVisualAuditor,
} from './native-auditors.js';
import { createNavigationAuditor } from './navigation-auditor.js';
import { createExperienceAuditor } from './experience-auditor.js';
import { createTechnicalSeoAuditor } from './technical-seo-auditor.js';
import { createPrivacyAuditor } from './privacy-auditor.js';
import { createExtendedResponsiveAuditor } from './extended-responsive-auditor.js';

export const AUDITOR_ALLOWLIST: Readonly<Record<string, () => Auditor>> = {
  navigation: createNavigationAuditor,
  responsive: createResponsiveAuditor,
  'responsive-extended': createExtendedResponsiveAuditor,
  security: createSecurityAuditor,
  discoverability: createDiscoverabilityAuditor,
  'technical-seo': createTechnicalSeoAuditor,
  privacy: createPrivacyAuditor,
  compatibility: createCompatibilityAuditor,
  accessibility: createAccessibilityAuditor,
  performance: createPerformanceAuditor,
  experience: createExperienceAuditor,
  visual: createVisualAuditor,
};

export function selectAllowedAuditors(requested: readonly string[]): Auditor[] {
  const selected: Auditor[] = [AUDITOR_ALLOWLIST['navigation']!()];
  const seen = new Set<string>(['navigation']);
  for (const name of requested) {
    if (seen.has(name)) continue;
    const factory = Object.hasOwn(AUDITOR_ALLOWLIST, name)
      ? AUDITOR_ALLOWLIST[name]
      : undefined;
    if (factory) {
      seen.add(name);
      selected.push(factory());
    }
  }
  return selected;
}

export interface AuditExecutionPlan {
  readonly activeAuditors: readonly Auditor[];
  readonly isStubCoverageOnly: boolean;
  readonly plannedByAuditor: ReadonlyMap<string, PlannedCheck[]>;
  readonly matrixPlan: BrowserMatrixPlan;
  readonly plannedWork: AuditRun['plannedWork'];
  readonly unimplementedCoverage: readonly CoverageEntry[];
}

export async function createAuditPlan(input: {
  readonly config: Readonly<AuditConfig>;
  readonly targetUrl: string;
  readonly activeAuditors: readonly Auditor[];
  readonly context: AuditorContext;
}): Promise<AuditExecutionPlan> {
  const { config, targetUrl, activeAuditors, context } = input;
  const isStubCoverageOnly =
    activeAuditors.length === 1 && activeAuditors[0]?.id === 'fixture-stub';

  const plannedByAuditor = new Map<string, PlannedCheck[]>();
  const ruleSpecsById = new Map<string, MatrixRuleSpec>();

  for (const auditor of activeAuditors) {
    const checks = await auditor.plan(context);
    plannedByAuditor.set(auditor.id, checks);
    for (const check of checks) {
      if (!ruleSpecsById.has(check.ruleId)) {
        ruleSpecsById.set(check.ruleId, {
          ruleId: check.ruleId,
          ruleVersion: check.ruleVersion,
        });
      }
    }
  }

  const matrixPlan = buildBrowserMatrix({
    browsers: config.browsers,
    viewports: config.viewports,
    targets: [targetUrl],
    rules: Array.from(ruleSpecsById.values()),
    ...(config.scope.mode === 'fixture'
      ? {}
      : { clockSettings: LIVE_CLOCK_SETTINGS }),
  });

  const totalChecks = Array.from(plannedByAuditor.values()).reduce(
    (sum, list) => sum + list.length,
    0,
  );
  const plannedWork: AuditRun['plannedWork'] = {
    totalTargets: 1,
    totalRules: ruleSpecsById.size > 0 ? ruleSpecsById.size : totalChecks,
    totalChecks,
  };

  const registeredIds = new Set(activeAuditors.map((a) => a.id));
  const defaultEnv: {
    browser: AuditConfig['browsers'][number];
    viewport: Viewport;
  } = {
    browser: config.browsers[0] ?? 'chromium',
    viewport: config.viewports[0] ?? { width: 375, height: 812 },
  };

  const unimplementedCoverage: CoverageEntry[] = [];
  for (const requestedAuditor of config.auditors) {
    if (!registeredIds.has(requestedAuditor)) {
      unimplementedCoverage.push({
        targetId: targetUrl,
        ruleId: `${requestedAuditor}.not-enabled`,
        environment: defaultEnv,
        planned: false,
        outcome: 'not-tested',
        reason: `Auditor '${requestedAuditor}' was not enabled in this run`,
      });
    }
  }

  return {
    activeAuditors,
    isStubCoverageOnly,
    plannedByAuditor,
    matrixPlan,
    plannedWork,
    unimplementedCoverage,
  };
}
