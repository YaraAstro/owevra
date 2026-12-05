import type { PageSnapshot } from '@owerva/browser';
import {
  DEFAULT_MAX_SITEMAP_BYTES,
  discoverSite,
  type CrawlPageOutcome,
} from '@owerva/crawler';
import type {
  CoverageEntry,
  Environment,
  Evidence,
  Finding,
  TestResult,
} from '@owerva/schema';
import type { Auditor, AuditorContext, PlannedCheck } from './auditor.js';

const NAVIGATION_RULE_ID = 'navigation.page-load';
const NAVIGATION_RULE_VERSION = '1.0.0';

function configuredEnvironments(context: AuditorContext): Environment[] {
  const envs: Environment[] = [];
  for (const browser of context.config.browsers) {
    for (const viewport of context.config.viewports) {
      envs.push({ browser, viewport });
    }
  }
  if (envs.length === 0) {
    envs.push({
      browser: 'chromium',
      viewport: { width: 375, height: 812 },
    });
  }
  return envs;
}

/**
 * Real browser-backed navigation and discovery auditor.
 * Replaces the T12 reachability stub by driving Playwright through @owerva/browser
 * and BFS discovery through @owerva/crawler.
 */
export function createNavigationAuditor(): Auditor {
  return {
    id: 'navigation',
    version: NAVIGATION_RULE_VERSION,

    plan(context): PlannedCheck[] {
      return configuredEnvironments(context).map((environment) => ({
        ruleId: NAVIGATION_RULE_ID,
        ruleVersion: NAVIGATION_RULE_VERSION,
        targetId: context.targetUrl,
        environment,
      }));
    },

    async run(context, signal) {
      const environments = configuredEnvironments(context);
      const primaryEnv = environments[0]!;
      const screenshotMode = context.config.evidence.screenshots;
      const captureAlways = screenshotMode === 'always';

      const results: TestResult[] = [];
      const findings: Finding[] = [];
      const coverage: CoverageEntry[] = [];
      const artifacts: Evidence[] = [];

      const cachedSnapshots = new Map<string, PageSnapshot>();
      const failedSeeds: Array<{
        url: string;
        outcome: 'not-tested' | 'scanner-error';
        reason: string;
        evidenceId: string;
      }> = [];

      let evidenceIdx = 0;

      const recordPageSnapshot = async (
        targetId: string,
        env: Environment,
        snapshot: PageSnapshot,
        planned: boolean,
      ) => {
        evidenceIdx += 1;
        const okStatus =
          snapshot.status !== null &&
          snapshot.status >= 200 &&
          snapshot.status < 400;
        const incompleteLoad = snapshot.loadEventObserved === false;
        const outcome = !okStatus
          ? 'failed'
          : incompleteLoad
            ? 'manual-review'
            : 'passed';
        const evidenceIds: string[] = [];

        const navEv = await context.recordEvidence({
          kind: 'network-log',
          mime: 'application/json',
          content: JSON.stringify({
            requestedUrl: snapshot.requestedUrl,
            finalUrl: snapshot.finalUrl,
            status: snapshot.status,
            loadEventObserved: snapshot.loadEventObserved ?? true,
            title: snapshot.title,
            viewport: snapshot.viewport,
            environment: env,
            environmentMetadata: snapshot.environmentMetadata,
            pageErrorsCount: snapshot.pageErrors.length,
            pageErrors: snapshot.pageErrors.slice(0, 50),
            consoleErrorsCount: snapshot.consoleMessages.filter(
              (message) => message.type === 'error',
            ).length,
            consoleErrors: snapshot.consoleMessages
              .filter((message) => message.type === 'error')
              .slice(0, 50),
            scanPolicyBlockedRequestsCount: snapshot.requests.filter(
              (request) => request.blockedReason !== undefined,
            ).length,
            requestsCount: snapshot.requests.length,
            responsesCount: snapshot.responses.length,
          }),
          hint: `navigation-${env.browser}-${env.viewport.width}x${env.viewport.height}-${evidenceIdx}`,
          source: 'navigation',
          sourceVersion: NAVIGATION_RULE_VERSION,
        });
        artifacts.push(navEv);
        evidenceIds.push(navEv.id);

        context.observations.pages.push({
          url: targetId,
          finalUrl: snapshot.finalUrl,
          environment: env,
          snapshot,
          evidenceIds: [navEv.id],
        });

        let screenshotBuf = snapshot.screenshot;
        if (!screenshotBuf && !okStatus && screenshotMode === 'on-failure') {
          const retryWithShot = await context.openPage(
            {
              url: snapshot.finalUrl,
              browser: env.browser,
              viewport: env.viewport,
              captureScreenshot: true,
            },
            signal,
          );
          if (retryWithShot.outcome === 'completed') {
            screenshotBuf = retryWithShot.snapshot.screenshot;
          }
        }

        if (screenshotBuf && screenshotMode !== 'never') {
          const shotEv = await context.recordEvidence({
            kind: 'screenshot',
            mime: 'image/png',
            content: screenshotBuf,
            hint: `screenshot-${evidenceIdx}-${env.viewport.width}x${env.viewport.height}`,
            source: 'navigation',
            sourceVersion: NAVIGATION_RULE_VERSION,
          });
          artifacts.push(shotEv);
          evidenceIds.push(shotEv.id);
        }

        const failureReason =
          snapshot.status === null
            ? 'Navigation completed without an HTTP status code'
            : `Unexpected HTTP status ${snapshot.status}`;
        const incompleteReason =
          'DOMContentLoaded completed, but the full load event was not observed; rendering and later runtime errors may be incomplete';

        results.push({
          ruleId: NAVIGATION_RULE_ID,
          ruleVersion: NAVIGATION_RULE_VERSION,
          targetId,
          outcome,
          evidenceIds,
          ...(!okStatus
            ? { reason: failureReason }
            : incompleteLoad
              ? { reason: incompleteReason }
              : {}),
        });

        coverage.push({
          targetId,
          ruleId: NAVIGATION_RULE_ID,
          environment: env,
          planned,
          outcome,
          ...(!okStatus
            ? { reason: failureReason }
            : incompleteLoad
              ? { reason: incompleteReason }
              : {}),
        });

        if (!okStatus) {
          findings.push({
            observationId: `obs-${context.runId}-nav-${evidenceIdx}`,
            ruleId: NAVIGATION_RULE_ID,
            ruleVersion: NAVIGATION_RULE_VERSION,
            targetId,
            location: { url: snapshot.finalUrl },
            environment: env,
            severity: 'high',
            confidence: 'high',
            verification: 'verified',
            lifecycle: 'open',
            evidenceIds,
            expected: 'HTTP 2xx/3xx response from approved target',
            actual: failureReason,
            remediation: 'Verify target route exists and returns HTTP 2xx/3xx',
          });
        }
      };

      const discovery = await discoverSite({
        seedUrl: context.targetUrl,
        suppliedRoutes: context.config.target.routes,
        policy: context.policy,
        budget: context.budget,
        maxDepth: context.config.scope.maxDepth,
        includeSitemap: context.config.target.includeSitemap ?? false,
        fetchSitemap: async (sitemapUrl) => {
          const response = await context.fetch(sitemapUrl, {
            category: 'navigation',
            method: 'GET',
            headers: { Accept: 'application/xml, text/xml' },
            maxResponseBytes: DEFAULT_MAX_SITEMAP_BYTES,
          });
          if (response.outcome !== 'completed') {
            throw new Error(`Sitemap fetch failed: ${response.reason}`);
          }
          if (response.status === 404) return null;
          if (response.status !== 200) {
            throw new Error(`Sitemap returned HTTP ${response.status}`);
          }
          if (response.body.byteLength > DEFAULT_MAX_SITEMAP_BYTES) {
            throw new Error('Sitemap exceeds maximum size');
          }
          return response.body.toString('utf8');
        },
        minRemainingMs:
          context.config.scope.mode === 'fixture'
            ? 0
            : Math.min(60_000, Math.floor(context.config.scope.maxDurationMs / 2)),
        signal,
        fetchPage: async (url, pageSignal): Promise<CrawlPageOutcome> => {
          const opened = await context.openPage(
            {
              url,
              browser: primaryEnv.browser,
              viewport: primaryEnv.viewport,
              captureScreenshot: captureAlways,
            },
            pageSignal,
          );

          if (opened.outcome === 'completed') {
            cachedSnapshots.set(url, opened.snapshot);
            cachedSnapshots.set(opened.snapshot.finalUrl, opened.snapshot);
            return {
              kind: 'http',
              statusCode: opened.snapshot.status ?? 0,
              finalUrl: opened.snapshot.finalUrl,
              anchors: opened.snapshot.anchors,
              loadEventObserved: opened.snapshot.loadEventObserved,
            };
          }

          const failureEv = await context.recordEvidence({
            kind: 'network-log',
            mime: 'application/json',
            content: JSON.stringify({
              requestedUrl: url,
              outcome: opened.outcome,
              reason: opened.reason,
              status: opened.status ?? null,
              pageErrors: opened.pageErrors?.slice(0, 50) ?? [],
              consoleErrors: opened.consoleErrors ?? [],
              responseCount: opened.responseCount ?? 0,
              blockedRequestReasons: opened.blockedRequestReasons ?? [],
              budget: context.budget.snapshot(),
            }),
            hint: `navigation-failure-${failedSeeds.length + 1}`,
            source: 'navigation',
            sourceVersion: NAVIGATION_RULE_VERSION,
          });
          artifacts.push(failureEv);

          if (opened.outcome === 'not-tested') {
            failedSeeds.push({
              url,
              outcome: 'not-tested',
              reason: opened.reason,
              evidenceId: failureEv.id,
            });
            return {
              kind: 'budget-skipped',
              reason: opened.reason,
            };
          }

          failedSeeds.push({
            url,
            outcome: 'scanner-error',
            reason: opened.reason,
            evidenceId: failureEv.id,
          });
          return {
            kind: 'error',
            failureKind: /timed? ?out|timeout/i.test(opened.reason)
              ? 'timeout'
              : /crash/i.test(opened.reason)
                ? 'browser-crash'
                : 'unknown',
            reason: opened.reason,
          };
        },
      });

      context.observations.crawlLedger = discovery.ledger;

      const ledgerEv = await context.recordEvidence({
        kind: 'network-log',
        mime: 'application/json',
        content: JSON.stringify(discovery.ledger, null, 2),
        hint: 'crawl-ledger',
        source: 'crawler',
        sourceVersion: NAVIGATION_RULE_VERSION,
      });
      artifacts.push(ledgerEv);

      const pagesToAudit =
        discovery.visitedPages.length > 0
          ? discovery.visitedPages
          : [{ url: context.targetUrl, depth: 0 }];

      const primarySeedFailure =
        discovery.visitedPages.length === 0
          ? (failedSeeds[0] ?? {
              url: context.targetUrl,
              outcome: 'scanner-error' as const,
              reason: 'Navigation produced no visited pages',
              evidenceId: ledgerEv.id,
            })
          : undefined;

      for (const pageRecord of pagesToAudit) {
        for (let envIdx = 0; envIdx < environments.length; envIdx += 1) {
          const env = environments[envIdx]!;
          const isPrimary = envIdx === 0;

          if (isPrimary && primarySeedFailure && pageRecord.url === context.targetUrl) {
            results.push({
              ruleId: NAVIGATION_RULE_ID,
              ruleVersion: NAVIGATION_RULE_VERSION,
              targetId: primarySeedFailure.url,
              outcome: primarySeedFailure.outcome,
              evidenceIds: [ledgerEv.id, primarySeedFailure.evidenceId],
              reason: primarySeedFailure.reason,
            });
            coverage.push({
              targetId: primarySeedFailure.url,
              ruleId: NAVIGATION_RULE_ID,
              environment: env,
              planned: true,
              outcome: primarySeedFailure.outcome,
              reason: primarySeedFailure.reason,
            });
            continue;
          }

          if (isPrimary && cachedSnapshots.has(pageRecord.url)) {
            await recordPageSnapshot(
              pageRecord.url,
              env,
              cachedSnapshots.get(pageRecord.url)!,
              pageRecord.depth === 0,
            );
            continue;
          }

          if (signal.aborted || context.budget.cancelled) {
            const reason = 'Cancelled or budget exhausted before viewport navigation';
            results.push({
              ruleId: NAVIGATION_RULE_ID,
              ruleVersion: NAVIGATION_RULE_VERSION,
              targetId: pageRecord.url,
              outcome: 'not-tested',
              evidenceIds: [ledgerEv.id],
              reason,
            });
            coverage.push({
              targetId: pageRecord.url,
              ruleId: NAVIGATION_RULE_ID,
              environment: env,
              planned: pageRecord.depth === 0,
              outcome: 'not-tested',
              reason,
            });
            continue;
          }

          const opened = await context.openPage(
            {
              url: pageRecord.url,
              browser: env.browser,
              viewport: env.viewport,
              captureScreenshot: captureAlways,
            },
            signal,
          );

          if (opened.outcome === 'completed') {
            await recordPageSnapshot(
              pageRecord.url,
              env,
              opened.snapshot,
              pageRecord.depth === 0,
            );
          } else {
            results.push({
              ruleId: NAVIGATION_RULE_ID,
              ruleVersion: NAVIGATION_RULE_VERSION,
              targetId: pageRecord.url,
              outcome: opened.outcome,
              evidenceIds: [ledgerEv.id],
              reason: opened.reason,
            });
            coverage.push({
              targetId: pageRecord.url,
              ruleId: NAVIGATION_RULE_ID,
              environment: env,
              planned: pageRecord.depth === 0,
              outcome: opened.outcome,
              reason: opened.reason,
            });
          }
        }
      }

      for (const failure of failedSeeds) {
        if (primarySeedFailure?.url === failure.url) continue;
        results.push({
          ruleId: NAVIGATION_RULE_ID,
          ruleVersion: NAVIGATION_RULE_VERSION,
          targetId: failure.url,
          outcome: failure.outcome,
          evidenceIds: [ledgerEv.id, failure.evidenceId],
          reason: failure.reason,
        });
        coverage.push({
          targetId: failure.url,
          ruleId: NAVIGATION_RULE_ID,
          environment: primaryEnv,
          planned: false,
          outcome: failure.outcome,
          reason: failure.reason,
        });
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
