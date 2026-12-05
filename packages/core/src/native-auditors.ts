import {
  AXE_ADAPTER_VERSION,
  runAxeAudit,
} from '@owerva/adapter-axe';
import {
  LIGHTHOUSE_ADAPTER_VERSION,
  runLighthouseAudit,
} from '@owerva/adapter-lighthouse';
import { getChromiumExecutablePath } from '@owerva/browser';
import {
  COMPAT_RULES,
  COMPAT_RULE_VERSION,
  COMPAT_RULE_WEB_FEATURES,
  evaluateCompatibility,
  evaluateWebFeaturesAdvisory,
} from '@owerva/auditor-compatibility';
import {
  DISC_RULE_VERSION,
  RULE_BROKEN_LINKS,
  RULE_TITLE,
  evaluateBrokenLinks,
  evaluateDocumentTitle,
} from '@owerva/auditor-discoverability';
import {
  OVERFLOW_RULE_ID,
  OVERFLOW_RULE_VERSION,
  evaluateHorizontalOverflow,
} from '@owerva/auditor-responsive';
import {
  RULE_COOKIES,
  RULE_CSP,
  RULE_FRAMING,
  RULE_HTTPS_HSTS,
  RULE_MIXED_CONTENT,
  RULE_REFERRER,
  RULE_XCTO,
  SEC_RULE_VERSION,
  evaluateSecurityHeaders,
  evaluateTransportSecurity,
} from '@owerva/auditor-security';
import {
  captureDeterministicScreenshot,
  createPendingBaseline,
  runVisualComparison,
  VISUAL_RULE_ID,
  VISUAL_RULE_VERSION,
} from '@owerva/auditor-visual';
import type {
  CoverageEntry,
  Environment,
  Evidence,
  Finding,
  TestResult,
} from '@owerva/schema';
import type { Auditor, AuditorContext, PlannedCheck } from './auditor.js';

function defaultEnvironments(context: AuditorContext): Environment[] {
  const envs: Environment[] = [];
  for (const browser of context.config.browsers) {
    for (const viewport of context.config.viewports) {
      envs.push({ browser, viewport });
    }
  }
  return envs.length > 0
    ? envs
    : [{ browser: 'chromium', viewport: { width: 375, height: 812 } }];
}

export function createVisualAuditor(): Auditor {
  return {
    id: 'visual',
    version: VISUAL_RULE_VERSION,
    plan(context): PlannedCheck[] {
      return [{
        ruleId: VISUAL_RULE_ID,
        ruleVersion: VISUAL_RULE_VERSION,
        targetId: context.targetUrl,
        environment: defaultEnvironments(context)[0]!,
      }];
    },
    async run(context, signal) {
      const env = defaultEnvironments(context)[0]!;
      const scope = context.browserSessionScope ?? { policy: context.policy, budget: context.budget };
      const artifacts: Evidence[] = [];
      const recordEvidence = async (input: Parameters<AuditorContext['recordEvidence']>[0]) => {
        const evidence = await context.recordEvidence(input);
        artifacts.push(evidence);
        return evidence;
      };
      if (context.visualBaseline) {
        const compared = await runVisualComparison({
          runId: context.runId,
          targetUrl: context.targetUrl,
          scope,
          baseline: context.visualBaseline.metadata,
          baselineBuffer: context.visualBaseline.image,
          browser: env.browser,
          viewport: env.viewport,
          recordEvidence,
          signal,
        });
        return {
          runId: context.runId,
          results: [...compared.results],
          findings: [...compared.findings],
          coverage: [...compared.coverage],
          artifacts,
        };
      }

      const capture = await captureDeterministicScreenshot({
        targetUrl: context.targetUrl,
        scope,
        browser: env.browser,
        viewport: env.viewport,
        signal,
      });
      if (capture.outcome !== 'completed') {
        return {
          runId: context.runId,
          results: [{ ruleId: VISUAL_RULE_ID, ruleVersion: VISUAL_RULE_VERSION, targetId: context.targetUrl, outcome: capture.outcome, evidenceIds: [], reason: capture.reason }],
          findings: [],
          coverage: [{ targetId: context.targetUrl, ruleId: VISUAL_RULE_ID, environment: env, planned: true, outcome: capture.outcome, reason: capture.reason }],
          artifacts,
        };
      }
      const screenshot = await recordEvidence({
        kind: 'screenshot', mime: 'image/png', content: capture.buffer,
        source: '@owerva/auditor-visual', sourceVersion: VISUAL_RULE_VERSION,
        hint: 'visual-candidate',
      });
      const pending = createPendingBaseline({
        baselineId: `candidate-${context.runId}`,
        approvedRunId: context.runId,
        target: context.targetUrl,
        scenario: 'default', state: 'default',
        browser: env.browser,
        browserVersion: capture.browserVersion,
        ruleVersion: VISUAL_RULE_VERSION,
        viewport: env.viewport,
        captureBuffer: capture.buffer,
        evidenceId: screenshot.id,
        relativeKey: screenshot.relativeKey,
      });
      const metadata = await recordEvidence({
        kind: 'metrics', mime: 'application/json', content: JSON.stringify(pending, null, 2),
        source: '@owerva/auditor-visual', sourceVersion: VISUAL_RULE_VERSION,
        hint: 'visual-candidate-metadata',
      });
      const reason = 'Visual candidate captured; comparison awaits separate baseline approval';
      return {
        runId: context.runId,
        results: [{ ruleId: VISUAL_RULE_ID, ruleVersion: VISUAL_RULE_VERSION, targetId: context.targetUrl, outcome: 'not-tested', evidenceIds: [screenshot.id, metadata.id], reason }],
        findings: [],
        coverage: [{ targetId: context.targetUrl, ruleId: VISUAL_RULE_ID, environment: env, planned: true, outcome: 'not-tested', reason }],
        artifacts,
      };
    },
  };
}

export function createResponsiveAuditor(): Auditor {
  return {
    id: 'responsive',
    version: OVERFLOW_RULE_VERSION,

    plan(context): PlannedCheck[] {
      return defaultEnvironments(context).map((environment) => ({
        ruleId: OVERFLOW_RULE_ID,
        ruleVersion: OVERFLOW_RULE_VERSION,
        targetId: context.targetUrl,
        environment,
      }));
    },

    async run(context, signal) {
      const results: TestResult[] = [];
      const findings: Finding[] = [];
      const coverage: CoverageEntry[] = [];
      const artifacts: Evidence[] = [];

      const observed = context.observations.pages;
      if (observed.length === 0) {
        const env = defaultEnvironments(context)[0]!;
        const reason = 'No page observations available for responsive evaluation';
        return {
          runId: context.runId,
          results: [
            {
              ruleId: OVERFLOW_RULE_ID,
              ruleVersion: OVERFLOW_RULE_VERSION,
              targetId: context.targetUrl,
              outcome: 'not-tested',
              evidenceIds: [],
              reason,
            },
          ],
          findings: [],
          coverage: [
            {
              targetId: context.targetUrl,
              ruleId: OVERFLOW_RULE_ID,
              environment: env,
              planned: true,
              outcome: 'not-tested',
              reason,
            },
          ],
          artifacts: [],
        };
      }

      for (const page of observed) {
        if (signal.aborted) break;
        const evalOut = await evaluateHorizontalOverflow({
          runId: context.runId,
          targetId: page.url,
          environment: page.environment,
          snapshot: page.snapshot,
          screenshotMode: context.config.evidence.screenshots,
          planned: page.url === context.targetUrl,
          recordEvidence: (evInput) => context.recordEvidence(evInput),
          captureScreenshot: async () => {
            const shotPage = await context.openPage(
              {
                url: page.finalUrl,
                browser: page.environment.browser,
                viewport: page.environment.viewport,
                captureScreenshot: true,
              },
              signal,
            );
            return shotPage.outcome === 'completed'
              ? shotPage.snapshot.screenshot
              : undefined;
          },
        });
        const incomplete = page.snapshot.loadEventObserved === false;
        const incompleteReason =
          'Full load event was not observed; final responsive layout may differ';
        results.push(
          incomplete && evalOut.result.outcome === 'passed'
            ? { ...evalOut.result, outcome: 'not-tested', reason: incompleteReason }
            : evalOut.result,
        );
        coverage.push(
          incomplete && evalOut.coverage.outcome === 'passed'
            ? { ...evalOut.coverage, outcome: 'not-tested', reason: incompleteReason }
            : evalOut.coverage,
        );
        findings.push(...evalOut.findings);
        artifacts.push(...evalOut.artifacts);
      }

      return {
        runId: context.runId,
        results,
        findings,
        coverage,
        artifacts,
      };
    },
  };
}

export function createSecurityAuditor(): Auditor {
  const securityRules = [
    RULE_CSP,
    RULE_FRAMING,
    RULE_XCTO,
    RULE_REFERRER,
    RULE_COOKIES,
    RULE_HTTPS_HSTS,
    RULE_MIXED_CONTENT,
  ];

  return {
    id: 'security',
    version: SEC_RULE_VERSION,

    plan(context): PlannedCheck[] {
      const env = defaultEnvironments(context)[0]!;
      return securityRules.map((ruleId) => ({
        ruleId,
        ruleVersion: SEC_RULE_VERSION,
        targetId: context.targetUrl,
        environment: env,
      }));
    },

    async run(context) {
      const env = defaultEnvironments(context)[0]!;
      const primaryPage = context.observations.pages[0];

      if (!primaryPage) {
        const reason = 'No observed HTTP response metadata for security evaluation';
        return {
          runId: context.runId,
          results: securityRules.map((ruleId) => ({
            ruleId,
            ruleVersion: SEC_RULE_VERSION,
            targetId: context.targetUrl,
            outcome: 'not-tested' as const,
            evidenceIds: [],
            reason,
          })),
          findings: [],
          coverage: securityRules.map((ruleId) => ({
            targetId: context.targetUrl,
            ruleId,
            environment: env,
            planned: true,
            outcome: 'not-tested' as const,
            reason,
          })),
          artifacts: [],
        };
      }

      const headerSnapshotEv = await context.recordEvidence({
        kind: 'network-log',
        mime: 'application/json',
        content: JSON.stringify({
          url: primaryPage.finalUrl,
          status: primaryPage.snapshot.status,
          headers: primaryPage.snapshot.documentHeaders,
        }),
        hint: 'security-headers',
        source: 'security-auditor',
        sourceVersion: SEC_RULE_VERSION,
      });

      const evidenceIds = [...primaryPage.evidenceIds, headerSnapshotEv.id];
      const headersOut = evaluateSecurityHeaders({
        runId: context.runId,
        targetId: primaryPage.url,
        url: primaryPage.finalUrl,
        status: primaryPage.snapshot.status,
        headers: primaryPage.snapshot.documentHeaders,
        environment: primaryPage.environment,
        evidenceIds,
        planned: true,
      });

      const transportOut = evaluateTransportSecurity({
        runId: context.runId,
        targetId: primaryPage.url,
        url: primaryPage.finalUrl,
        mode: context.config.scope.mode,
        headers: primaryPage.snapshot.documentHeaders,
        subresourceUrls: primaryPage.snapshot.requests.map((r) => r.url),
        environment: primaryPage.environment,
        evidenceIds,
        planned: true,
      });

      return {
        runId: context.runId,
        results: [...headersOut.results, ...transportOut.results],
        findings: [...headersOut.findings, ...transportOut.findings],
        coverage: [...headersOut.coverage, ...transportOut.coverage],
        artifacts: [headerSnapshotEv],
      };
    },
  };
}

export function createDiscoverabilityAuditor(): Auditor {
  return {
    id: 'discoverability',
    version: DISC_RULE_VERSION,

    plan(context): PlannedCheck[] {
      const env = defaultEnvironments(context)[0]!;
      return [
        {
          ruleId: RULE_TITLE,
          ruleVersion: DISC_RULE_VERSION,
          targetId: context.targetUrl,
          environment: env,
        },
        {
          ruleId: RULE_BROKEN_LINKS,
          ruleVersion: DISC_RULE_VERSION,
          targetId: context.targetUrl,
          environment: env,
        },
      ];
    },

    async run(context) {
      const env = defaultEnvironments(context)[0]!;
      const primaryPage = context.observations.pages[0];

      if (!primaryPage) {
        const reason = 'No observed page snapshot for discoverability evaluation';
        return {
          runId: context.runId,
          results: [RULE_TITLE, RULE_BROKEN_LINKS].map((ruleId) => ({
            ruleId,
            ruleVersion: DISC_RULE_VERSION,
            targetId: context.targetUrl,
            outcome: 'not-tested' as const,
            evidenceIds: [],
            reason,
          })),
          findings: [],
          coverage: [RULE_TITLE, RULE_BROKEN_LINKS].map((ruleId) => ({
            targetId: context.targetUrl,
            ruleId,
            environment: env,
            planned: true,
            outcome: 'not-tested' as const,
            reason,
          })),
          artifacts: [],
        };
      }

      const titleOut = evaluateDocumentTitle({
        runId: context.runId,
        targetId: primaryPage.url,
        url: primaryPage.finalUrl,
        title: primaryPage.snapshot.title,
        environment: primaryPage.environment,
        evidenceIds: primaryPage.evidenceIds,
        planned: true,
      });

      const ledgerEntries = context.observations.crawlLedger?.entries ?? [];
      const linksOut = evaluateBrokenLinks({
        runId: context.runId,
        targetId: primaryPage.url,
        entries: ledgerEntries,
        environment: primaryPage.environment,
        evidenceIds: primaryPage.evidenceIds,
        planned: true,
      });

      const incomplete = primaryPage.snapshot.loadEventObserved === false;
      const incompleteReason =
        'Full load event was not observed; page metadata or discovered links may be incomplete';
      const results = [...titleOut.results, ...linksOut.results].map((result) =>
        incomplete && result.outcome === 'passed'
          ? { ...result, outcome: 'not-tested' as const, reason: incompleteReason }
          : result,
      );
      const coverage = [...titleOut.coverage, ...linksOut.coverage].map((entry) =>
        incomplete && entry.outcome === 'passed'
          ? { ...entry, outcome: 'not-tested' as const, reason: incompleteReason }
          : entry,
      );

      return {
        runId: context.runId,
        results,
        findings: [...titleOut.findings, ...linksOut.findings],
        coverage,
        artifacts: [],
      };
    },
  };
}

export function createAccessibilityAuditor(): Auditor {
  return {
    id: 'accessibility',
    version: AXE_ADAPTER_VERSION,

    plan(context): PlannedCheck[] {
      const env = defaultEnvironments(context)[0]!;
      return [
        {
          ruleId: 'OWERVA-A11Y-SCAN',
          ruleVersion: AXE_ADAPTER_VERSION,
          targetId: context.targetUrl,
          environment: env,
        },
      ];
    },

    async run(context, signal) {
      const env = defaultEnvironments(context)[0]!;
      const collectedArtifacts: Evidence[] = [];

      const res = await runAxeAudit({
        runId: context.runId,
        targetUrl: context.targetUrl,
        environment: env,
        scope: context.browserSessionScope ?? {
          policy: context.policy,
          budget: context.budget,
        },
        timeoutMs: Math.min(30_000, Math.max(1, context.budget.remainingDurationMs - 5_000)),
        captureScreenshot: context.config.evidence.screenshots === 'always',
        recordEvidence: async (evInput) => {
          const ev = await context.recordEvidence(evInput);
          collectedArtifacts.push(ev);
          return ev;
        },
        signal,
      });

      if (res.outcome !== 'completed') {
        return {
          runId: context.runId,
          results: [
            {
              ruleId: 'OWERVA-A11Y-SCAN',
              ruleVersion: AXE_ADAPTER_VERSION,
              targetId: context.targetUrl,
              outcome: res.outcome,
              evidenceIds: [],
              reason: res.reason,
            },
          ],
          findings: [],
          coverage: [
            {
              targetId: context.targetUrl,
              ruleId: 'OWERVA-A11Y-SCAN',
              environment: env,
              planned: true,
              outcome: res.outcome,
              reason: res.reason,
            },
          ],
          artifacts: collectedArtifacts,
        };
      }

      return {
        runId: context.runId,
        results: [...res.normalized.results],
        findings: [...res.normalized.findings],
        coverage: [...res.normalized.coverage],
        artifacts: collectedArtifacts,
      };
    },
  };
}

const PERF_RULE_IDS = [
  'OWERVA-PERF-LCP',
  'OWERVA-PERF-CLS',
  'OWERVA-PERF-FCP',
  'OWERVA-PERF-TBT',
  'OWERVA-PERF-TTFB',
] as const;

export function createPerformanceAuditor(): Auditor {
  return {
    id: 'performance',
    version: LIGHTHOUSE_ADAPTER_VERSION,

    plan(context): PlannedCheck[] {
      const env = defaultEnvironments(context)[0]!;
      return PERF_RULE_IDS.map((ruleId) => ({
        ruleId,
        ruleVersion: LIGHTHOUSE_ADAPTER_VERSION,
        targetId: context.targetUrl,
        environment: env,
      }));
    },

    async run(context, signal) {
      const env = defaultEnvironments(context)[0]!;
      const collectedArtifacts: Evidence[] = [];

      const res = await runLighthouseAudit({
        runId: context.runId,
        targetUrl: context.targetUrl,
        environment: env,
        policy: context.policy,
        budget: context.budget,
        ...(context.browserSessionScope?.brokerFetch
          ? { brokerFetch: context.browserSessionScope.brokerFetch }
          : {}),
        chromePath: getChromiumExecutablePath(),
        recordEvidence: async (evInput) => {
          const ev = await context.recordEvidence(evInput);
          collectedArtifacts.push(ev);
          return ev;
        },
        signal,
      });

      if (res.outcome !== 'completed') {
        return {
          runId: context.runId,
          results: PERF_RULE_IDS.map((ruleId) => ({
            ruleId,
            ruleVersion: LIGHTHOUSE_ADAPTER_VERSION,
            targetId: context.targetUrl,
            outcome: res.outcome,
            evidenceIds: [],
            reason: res.reason,
          })),
          findings: [],
          coverage: PERF_RULE_IDS.map((ruleId) => ({
            targetId: context.targetUrl,
            ruleId,
            environment: env,
            planned: true,
            outcome: res.outcome,
            reason: res.reason,
          })),
          artifacts: collectedArtifacts,
        };
      }

      return {
        runId: context.runId,
        results: [...res.normalized.results],
        findings: [...res.normalized.findings],
        coverage: [...res.normalized.coverage],
        artifacts: collectedArtifacts,
      };
    },
  };
}

export function createCompatibilityAuditor(): Auditor {
  return {
    id: 'compatibility',
    version: COMPAT_RULE_VERSION,
    canAnalyzeAfterBudgetExhaustion: true,

    plan(context): PlannedCheck[] {
      const checks: PlannedCheck[] = [];
      for (const env of defaultEnvironments(context)) {
        for (const ruleId of COMPAT_RULES) {
          checks.push({
            ruleId,
            ruleVersion: COMPAT_RULE_VERSION,
            targetId: context.targetUrl,
            environment: env,
          });
        }
      }
      if (context.config.webFeaturesPolicy) {
        checks.push({
          ruleId: COMPAT_RULE_WEB_FEATURES,
          ruleVersion: COMPAT_RULE_VERSION,
          targetId: context.targetUrl,
          environment: defaultEnvironments(context)[0]!,
        });
      }
      return checks;
    },

    async run(context) {
      const collectedArtifacts: Evidence[] = [];
      const observations = context.observations.pages.map((p) => ({
        targetId: p.url,
        finalUrl: p.finalUrl,
        environment: p.environment,
        snapshot: p.snapshot,
        evidenceIds: p.evidenceIds,
      }));

      const out = await evaluateCompatibility({
        runId: context.runId,
        targetId: context.targetUrl,
        observations,
        recordEvidence: async (evInput) => {
          const ev = await context.recordEvidence(evInput);
          collectedArtifacts.push(ev);
          return ev;
        },
        planned: true,
      });

      const webPolicy = context.config.webFeaturesPolicy;
      const webFeaturesOut = webPolicy
        ? await evaluateWebFeaturesAdvisory({
            runId: context.runId,
            targetId: context.targetUrl,
            observedFeatures: webPolicy.declaredFeatureIds.map((featureId) => ({
              featureId,
              source: 'declared' as const,
              detail: 'Declared in scan configuration; usage not independently verified',
            })),
            targetPolicy: {
              browsers: webPolicy.targetBrowsers,
              ...(webPolicy.minVersions ? { minVersions: webPolicy.minVersions } : {}),
              ...(webPolicy.requireBaseline !== undefined ? { requireBaseline: webPolicy.requireBaseline } : {}),
            },
            observations,
            recordEvidence: async (evInput) => {
              const ev = await context.recordEvidence(evInput);
              collectedArtifacts.push(ev);
              return ev;
            },
            planned: true,
          })
        : null;
      const webFeatureReason = 'No declared web feature IDs and target-browser policy were supplied';
      const webFeatureResult: TestResult = {
        ruleId: COMPAT_RULE_WEB_FEATURES,
        ruleVersion: COMPAT_RULE_VERSION,
        targetId: context.targetUrl,
        outcome: 'not-tested',
        evidenceIds: [],
        reason: webFeatureReason,
      };
      const webFeatureCoverage: CoverageEntry = {
        targetId: context.targetUrl,
        ruleId: COMPAT_RULE_WEB_FEATURES,
        environment: defaultEnvironments(context)[0]!,
        planned: false,
        outcome: 'not-tested',
        reason: webFeatureReason,
      };

      return {
        runId: context.runId,
        results: [...out.results, ...(webFeaturesOut?.results ?? [webFeatureResult])],
        findings: [...out.findings, ...(webFeaturesOut?.findings ?? [])],
        coverage: [...out.coverage, ...(webFeaturesOut?.coverage ?? [webFeatureCoverage])],
        artifacts: collectedArtifacts,
      };
    },
  };
}
