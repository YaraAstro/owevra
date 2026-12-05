import { runApprovedBrowserSession } from '@owerva/browser';
import {
  RESPONSIVE_LAYOUT_RULE_VERSION,
  RULE_RESPONSIVE_CLIPPING,
  RULE_RESPONSIVE_LAYOUT_SHIFT,
  RULE_RESPONSIVE_OBSTRUCTION,
  RULE_RESPONSIVE_OVERLAP,
  RULE_RESPONSIVE_TEXT_OVERFLOW,
  collectResponsiveGeometry,
  evaluateExtendedResponsiveRules,
} from '@owerva/auditor-responsive';
import type { CoverageEntry, Evidence, Finding, TestResult } from '@owerva/schema';
import type { Auditor } from './auditor.js';

const RULES = [
  RULE_RESPONSIVE_CLIPPING,
  RULE_RESPONSIVE_TEXT_OVERFLOW,
  RULE_RESPONSIVE_OVERLAP,
  RULE_RESPONSIVE_OBSTRUCTION,
  RULE_RESPONSIVE_LAYOUT_SHIFT,
] as const;

function unavailable(
  targetId: string,
  environment: CoverageEntry['environment'],
  outcome: 'not-tested' | 'scanner-error',
  reason: string,
  planned = true,
) {
  return {
    results: RULES.map((ruleId): TestResult => ({
      ruleId, ruleVersion: RESPONSIVE_LAYOUT_RULE_VERSION, targetId,
      outcome, evidenceIds: [], reason,
    })),
    coverage: RULES.map((ruleId): CoverageEntry => ({
      targetId, ruleId, environment, planned, outcome, reason,
    })),
  };
}

const PARTIAL_LAYOUT_REASON = 'Full load event was not observed; final responsive layout may differ';

export function qualifyExtendedResponsivePartialLoad(input: {
  readonly results: readonly TestResult[];
  readonly coverage: readonly CoverageEntry[];
  readonly findings: readonly Finding[];
}) {
  return {
    results: input.results.map((result): TestResult =>
      result.outcome === 'passed' || result.outcome === 'failed'
        ? { ...result, outcome: 'manual-review', reason: result.reason ? `${result.reason}; ${PARTIAL_LAYOUT_REASON}` : PARTIAL_LAYOUT_REASON }
        : result,
    ),
    coverage: input.coverage.map((entry): CoverageEntry =>
      entry.outcome === 'passed' || entry.outcome === 'failed'
        ? { ...entry, outcome: 'manual-review', reason: entry.reason ? `${entry.reason}; ${PARTIAL_LAYOUT_REASON}` : PARTIAL_LAYOUT_REASON }
        : entry,
    ),
    findings: input.findings.map((finding): Finding => ({
      ...finding,
      confidence: 'medium', verification: 'manual-review',
      manualReviewReason: PARTIAL_LAYOUT_REASON,
      actual: `${finding.actual}; ${PARTIAL_LAYOUT_REASON}`,
    })),
  };
}

export function createExtendedResponsiveAuditor(): Auditor {
  return {
    id: 'responsive-extended',
    version: RESPONSIVE_LAYOUT_RULE_VERSION,
    plan(context) {
      const checks = [];
      for (const browser of context.config.browsers) {
        for (const viewport of context.config.viewports) {
          for (const ruleId of RULES) {
            checks.push({
              ruleId, ruleVersion: RESPONSIVE_LAYOUT_RULE_VERSION,
              targetId: context.targetUrl, environment: { browser, viewport },
            });
          }
        }
      }
      return checks;
    },
    async run(context, signal) {
      const results: TestResult[] = [];
      const coverage: CoverageEntry[] = [];
      const findings: Finding[] = [];
      const artifacts: Evidence[] = [];
      const observations = context.observations.pages;
      if (observations.length === 0) {
        for (const browser of context.config.browsers) {
          for (const viewport of context.config.viewports) {
            const blocked = unavailable(
              context.targetUrl, { browser, viewport }, 'not-tested',
              'No page observation available for expanded responsive checks',
            );
            results.push(...blocked.results);
            coverage.push(...blocked.coverage);
          }
        }
        return { runId: context.runId, results, coverage, findings, artifacts };
      }

      for (const observed of observations) {
        if (signal.aborted) break;
        const environment = observed.environment;
        const planned = observed.url === context.targetUrl;
        const session = await runApprovedBrowserSession({
          browser: environment.browser,
          viewport: environment.viewport,
          run: async (page, browserContext) => {
            await browserContext.addInitScript(() => {
              const tracked = window as unknown as {
                __owervaCls?: number;
                __owervaClsEntries?: number;
                __owervaClsInstalled?: boolean;
              };
              if (typeof PerformanceObserver === 'undefined' ||
                  !PerformanceObserver.supportedEntryTypes.includes('layout-shift')) return;
              tracked.__owervaClsInstalled = true;
              tracked.__owervaCls = 0;
              tracked.__owervaClsEntries = 0;
              new PerformanceObserver((list) => {
                for (const item of list.getEntries()) {
                  const shift = item as PerformanceEntry & { value?: number; hadRecentInput?: boolean };
                  if (!shift.hadRecentInput && typeof shift.value === 'number') {
                    tracked.__owervaCls = (tracked.__owervaCls ?? 0) + shift.value;
                    tracked.__owervaClsEntries = (tracked.__owervaClsEntries ?? 0) + 1;
                  }
                }
              }).observe({ type: 'layout-shift', buffered: true });
            });
            const response = await page.goto(observed.finalUrl, {
              waitUntil: 'commit', timeout: 15_000,
            });
            if (!response || response.status() >= 400) {
              throw new Error('Expanded responsive page did not return a successful response');
            }
            await page.locator('body').waitFor({ state: 'attached', timeout: 10_000 });
            let loadEventObserved = false;
            try {
              await page.waitForLoadState('load', { timeout: 5_000 });
              loadEventObserved = true;
            } catch {
              // A rendered DOM can still be inspected, but its layout is provisional.
            }
            const geometry = await collectResponsiveGeometry(page, { settleMs: 200 });
            const layoutShiftSupported = await page.evaluate(() =>
              typeof PerformanceObserver !== 'undefined' &&
              PerformanceObserver.supportedEntryTypes.includes('layout-shift'),
            );
            let screenshot: Buffer | undefined;
            if (context.config.evidence.screenshots !== 'never') {
              try {
                screenshot = await page.screenshot({ animations: 'disabled', timeout: 5_000 });
              } catch {
                // Keep geometry evidence when an optional screenshot cannot be captured.
              }
            }
            return { geometry, loadEventObserved, layoutShiftSupported, screenshot };
          },
        }, context.browserSessionScope ?? { policy: context.policy, budget: context.budget }, signal);

        if (session.outcome !== 'completed') {
          const blocked = unavailable(
            observed.url, environment, session.outcome,
            `Expanded responsive session: ${session.reason}`, planned,
          );
          results.push(...blocked.results);
          coverage.push(...blocked.coverage);
          continue;
        }

        const geometry = context.config.scope.mode === 'fixture'
          ? session.value.geometry
          : {
              ...session.value.geometry,
              textOverflows: session.value.geometry.textOverflows.map((sample) => ({
                ...sample, textSnippet: '[redacted]',
              })),
            };
        const evaluated = await evaluateExtendedResponsiveRules({
          runId: context.runId,
          targetId: observed.url,
          environment,
          geometry,
          screenshotMode: context.config.evidence.screenshots,
          planned,
          recordEvidence: (input) => context.recordEvidence(input),
          captureScreenshot: async () => session.value.screenshot,
        });
        let qualified = session.value.loadEventObserved
          ? evaluated : qualifyExtendedResponsivePartialLoad(evaluated);
        if (!session.value.layoutShiftSupported) {
          const reason = 'Layout-shift PerformanceObserver is unavailable in this browser';
          qualified = {
            ...qualified,
            results: qualified.results.map((result) => result.ruleId === RULE_RESPONSIVE_LAYOUT_SHIFT
              ? { ...result, outcome: 'not-tested' as const, reason } : result),
            coverage: qualified.coverage.map((entry) => entry.ruleId === RULE_RESPONSIVE_LAYOUT_SHIFT
              ? { ...entry, outcome: 'not-tested' as const, reason } : entry),
            findings: qualified.findings.filter((finding) => finding.ruleId !== RULE_RESPONSIVE_LAYOUT_SHIFT),
          };
        }
        results.push(...qualified.results);
        coverage.push(...qualified.coverage);
        findings.push(...qualified.findings);
        artifacts.push(...evaluated.artifacts);
      }
      return { runId: context.runId, results, coverage, findings, artifacts };
    },
  };
}
