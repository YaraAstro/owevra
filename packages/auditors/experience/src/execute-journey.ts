import type { AxeAnalyzer } from '@owerva/adapter-axe';
import {
  runApprovedBrowserSession,
  type BrowserSessionScope,
} from '@owerva/browser';
import type {
  CoverageEntry,
  Environment,
  Evidence,
  Finding,
  TestResult,
} from '@owerva/schema';
import {
  EXPERIENCE_RULE_VERSION,
  RULE_JOURNEY_STEP,
  buildManualScreenReaderChecklist,
  resolvePlaywrightLocator,
  runStatefulAxeCheck,
} from './stateful-a11y.js';
import {
  validateJourneyPlan,
  type ValidatedJourneyPlan,
  type ValidatedJourneyStep,
} from './validate-journey.js';

const DEFAULT_STEP_TIMEOUT_MS = 5_000;

export interface StepExecutionRecord {
  readonly stepId: string;
  readonly action: string;
  readonly expected: string;
  readonly observed: string;
  readonly outcome: 'passed' | 'failed' | 'skipped';
  readonly durationMs: number;
  readonly evidenceIds: readonly string[];
}

export interface RecordExperienceEvidence {
  (input: {
    readonly kind: 'screenshot' | 'metrics' | 'trace' | 'network-log';
    readonly mime: string;
    readonly content: Buffer | string;
    readonly source: string;
    readonly sourceVersion: string;
    readonly hint?: string;
  }): Promise<Evidence>;
}

export interface ExecuteJourneyInput {
  readonly runId: string;
  readonly baseUrl: string;
  readonly journey: unknown;
  readonly scope: BrowserSessionScope;
  readonly environment?: Environment;
  readonly allowWriteActions?: boolean;
  readonly recordTrace?: boolean;
  readonly defaultStepTimeoutMs?: number;
  readonly includeScreenReaderChecklist?: boolean;
  readonly axeAnalyzer?: AxeAnalyzer;
  readonly recordEvidence: RecordExperienceEvidence;
  readonly signal?: AbortSignal;
}

export interface ExecuteJourneyOutput {
  readonly journeyId: string;
  readonly outcome: 'passed' | 'failed' | 'not-tested' | 'scanner-error';
  readonly steps: readonly StepExecutionRecord[];
  readonly results: readonly TestResult[];
  readonly findings: readonly Finding[];
  readonly coverage: readonly CoverageEntry[];
  readonly artifacts: readonly Evidence[];
  readonly traceEvidence?: Evidence;
  readonly traceNote: string;
}

async function isLocatorFocused(
  locator: ReturnType<typeof resolvePlaywrightLocator>,
): Promise<boolean> {
  return locator.evaluate((el) => document.activeElement === el);
}

/**
 * Executes a validated declarative journey inside a fresh approved Playwright context.
 * Stops on first failed step, captures diagnostic screenshot/metadata, marks dependent
 * steps skipped, optionally stores restricted synthetic traces, and always cleans up.
 */
export async function executeJourney(
  input: ExecuteJourneyInput,
): Promise<ExecuteJourneyOutput> {
  const {
    runId,
    baseUrl,
    journey: rawJourney,
    scope,
    environment = { browser: 'chromium', viewport: { width: 1440, height: 900 } },
    allowWriteActions = false,
    recordTrace = false,
    defaultStepTimeoutMs = DEFAULT_STEP_TIMEOUT_MS,
    includeScreenReaderChecklist = true,
    axeAnalyzer,
    recordEvidence,
    signal,
  } = input;

  if (!scope.policy) {
    throw new Error('Scope policy unavailable (fail closed)');
  }

  // Validate all steps, actions, scope, and write permissions BEFORE launching a browser.
  const plan: ValidatedJourneyPlan = validateJourneyPlan(rawJourney, {
    policy: scope.policy,
    baseUrl,
    allowWriteActions,
  });

  const traceAllowed = recordTrace && scope.policy.mode === 'fixture';
  const traceNote = traceAllowed
    ? 'Playwright trace recorded for a synthetic fixture; raw zip archive is access restricted and not log-redacted (redactionStatus=not-applicable).'
    : recordTrace
      ? 'Playwright trace skipped because raw trace retention is limited to synthetic fixtures.'
      : 'Playwright trace not requested.';

  const stepRecords: StepExecutionRecord[] = [];
  const artifacts: Evidence[] = [];
  const axeResults: TestResult[] = [];
  const axeFindings: Finding[] = [];
  const axeCoverage: CoverageEntry[] = [];
  const statesTested: string[] = [];

  const sessionRes = await runApprovedBrowserSession(
    {
      browser: environment.browser,
      viewport: environment.viewport,
      recordTrace: traceAllowed,
      run: async (page) => {
        let failedStepId: string | undefined;

        for (const plannedStep of plan.steps) {
          if (failedStepId !== undefined) {
            stepRecords.push({
              stepId: plannedStep.stepId,
              action: plannedStep.step.action,
              expected: plannedStep.expected,
              observed: `Skipped due to prior failure at step '${failedStepId}'`,
              outcome: 'skipped',
              durationMs: 0,
              evidenceIds: [],
            });
            continue;
          }

          if (signal?.aborted || scope.budget.cancelled) {
            failedStepId = plannedStep.stepId;
            stepRecords.push({
              stepId: plannedStep.stepId,
              action: plannedStep.step.action,
              expected: plannedStep.expected,
              observed: 'Aborted or budget exhausted before step execution',
              outcome: 'skipped',
              durationMs: 0,
              evidenceIds: [],
            });
            continue;
          }

          const startedAt = Date.now();
          const stepEvidenceIds: string[] = [];
          const timeoutMs = plannedStep.step.timeoutMs ?? defaultStepTimeoutMs;

          try {
            const observed = await runSingleStep(
              plannedStep,
              page,
              timeoutMs,
              async (evInput) => {
                const ev = await recordEvidence(evInput);
                artifacts.push(ev);
                stepEvidenceIds.push(ev.id);
                return ev;
              },
              async (label) => {
                statesTested.push(label);
                const axeOut = await runStatefulAxeCheck({
                  runId,
                  targetId: baseUrl,
                  page,
                  environment,
                  captureScreenshot: false,
                  ...(axeAnalyzer !== undefined ? { analyzer: axeAnalyzer } : {}),
                  recordEvidence: async (evInput) => {
                    const ev = await recordEvidence(evInput);
                    artifacts.push(ev);
                    stepEvidenceIds.push(ev.id);
                    return ev;
                  },
                });
                if (axeOut.outcome === 'completed') {
                  axeResults.push(...axeOut.normalized.results);
                  axeFindings.push(...axeOut.normalized.findings);
                  axeCoverage.push(...axeOut.normalized.coverage);
                  const violations = axeOut.normalized.findings.filter(
                    (f) => f.verification === 'verified',
                  ).length;
                  if (violations > 0) {
                    throw new Error(
                      `Stateful axe-core check '${label}' found ${violations} accessibility violation(s)`,
                    );
                  }
                } else {
                  throw new Error(axeOut.reason);
                }
              },
            );

            stepRecords.push({
              stepId: plannedStep.stepId,
              action: plannedStep.step.action,
              expected: plannedStep.expected,
              observed,
              outcome: 'passed',
              durationMs: Math.max(0, Date.now() - startedAt),
              evidenceIds: stepEvidenceIds,
            });
          } catch (err) {
            failedStepId = plannedStep.stepId;
            const errMsg = err instanceof Error ? err.message : String(err);

            try {
              const shotBuf = await page.screenshot({ fullPage: false });
              const shotEv = await recordEvidence({
                kind: 'screenshot',
                mime: 'image/png',
                content: shotBuf,
                source: 'experience-auditor',
                sourceVersion: EXPERIENCE_RULE_VERSION,
                hint: `failure-${plannedStep.stepId}`,
              });
              artifacts.push(shotEv);
              stepEvidenceIds.push(shotEv.id);
            } catch {
              // Screenshot capture best-effort if page crashed
            }

            try {
              const diagEv = await recordEvidence({
                kind: 'metrics',
                mime: 'application/json',
                content: JSON.stringify({
                  stepId: plannedStep.stepId,
                  action: plannedStep.step.action,
                  url: page.url(),
                  error: errMsg,
                }),
                source: 'experience-auditor',
                sourceVersion: EXPERIENCE_RULE_VERSION,
                hint: `diagnostic-${plannedStep.stepId}`,
              });
              artifacts.push(diagEv);
              stepEvidenceIds.push(diagEv.id);
            } catch {
              // Ignore diagnostic recording error
            }

            stepRecords.push({
              stepId: plannedStep.stepId,
              action: plannedStep.step.action,
              expected: plannedStep.expected,
              observed: errMsg,
              outcome: 'failed',
              durationMs: Math.max(0, Date.now() - startedAt),
              evidenceIds: stepEvidenceIds,
            });
          }
        }
      },
    },
    scope,
    signal,
  );

  if (sessionRes.outcome !== 'completed') {
    return {
      journeyId: plan.journey.id,
      outcome: sessionRes.outcome,
      steps: stepRecords,
      results: [
        {
          ruleId: `${RULE_JOURNEY_STEP}.${plan.journey.id}`,
          ruleVersion: EXPERIENCE_RULE_VERSION,
          targetId: baseUrl,
          outcome: sessionRes.outcome,
          evidenceIds: [],
          reason: sessionRes.reason,
        },
      ],
      findings: [],
      coverage: [
        {
          targetId: baseUrl,
          ruleId: `${RULE_JOURNEY_STEP}.${plan.journey.id}`,
          environment,
          planned: true,
          outcome: sessionRes.outcome,
          reason: sessionRes.reason,
        },
      ],
      artifacts,
      traceNote,
    };
  }

  let traceEvidence: Evidence | undefined;
  if (sessionRes.traceBuffer) {
    traceEvidence = await recordEvidence({
      kind: 'trace',
      mime: 'application/zip',
      content: sessionRes.traceBuffer,
      source: 'experience-auditor',
      sourceVersion: EXPERIENCE_RULE_VERSION,
      hint: `trace-${plan.journey.id}`,
    });
    artifacts.push(traceEvidence);
  }

  const consoleErrors = sessionRes.consoleMessages.filter(
    (message) => message.type === 'error',
  );
  const hasBrowserErrors = sessionRes.pageErrors.length > 0 || consoleErrors.length > 0;
  const errorEvidence = hasBrowserErrors
    ? await recordEvidence({
        kind: 'network-log',
        mime: 'application/json',
        content: JSON.stringify({
          pageErrorsCount: sessionRes.pageErrors.length,
          pageErrors: sessionRes.pageErrors.slice(0, 50),
          consoleErrorsCount: consoleErrors.length,
          consoleErrors: consoleErrors.slice(0, 50),
        }),
        source: 'experience-auditor',
        sourceVersion: EXPERIENCE_RULE_VERSION,
        hint: `journey-console-${plan.journey.id}`,
      })
    : undefined;
  if (errorEvidence) artifacts.push(errorEvidence);

  const stepSummaryEv = await recordEvidence({
    kind: 'metrics',
    mime: 'application/json',
    content: JSON.stringify(
      {
        journeyId: plan.journey.id,
        traceNote,
        steps: stepRecords,
      },
      null,
      2,
    ),
    source: 'experience-auditor',
    sourceVersion: EXPERIENCE_RULE_VERSION,
    hint: `journey-${plan.journey.id}`,
  });
  artifacts.push(stepSummaryEv);

  const failedStep = stepRecords.find((s) => s.outcome === 'failed');
  const budgetSkippedStep = stepRecords.find(
    (step) =>
      step.outcome === 'skipped' &&
      step.observed === 'Aborted or budget exhausted before step execution',
  );
  const journeyOutcome = budgetSkippedStep
    ? 'not-tested'
    : failedStep || hasBrowserErrors
      ? 'failed'
      : 'passed';
  const errorReason = hasBrowserErrors
    ? `Browser reported ${sessionRes.pageErrors.length} uncaught page-error event(s) and ${consoleErrors.length} console-error event(s); inspect redacted journey evidence`
    : undefined;
  const failureReason = [
    ...(budgetSkippedStep
      ? [`Journey stopped before '${budgetSkippedStep.stepId}' because the run was aborted or the shared budget was exhausted`]
      : []),
    ...(failedStep
      ? [`Step '${failedStep.stepId}' (${failedStep.action}) failed: ${failedStep.observed}`]
      : []),
    ...(errorReason
      ? [budgetSkippedStep ? `${errorReason}; not classified as a site defect after budget exhaustion` : errorReason]
      : []),
  ].join('; ');
  const allEvidenceIds = Array.from(
    new Set([
      stepSummaryEv.id,
      ...stepRecords.flatMap((s) => s.evidenceIds),
      ...(traceEvidence ? [traceEvidence.id] : []),
      ...(errorEvidence ? [errorEvidence.id] : []),
    ]),
  );

  const results: TestResult[] = [
    {
      ruleId: `${RULE_JOURNEY_STEP}.${plan.journey.id}`,
      ruleVersion: EXPERIENCE_RULE_VERSION,
      targetId: baseUrl,
      outcome: journeyOutcome,
      evidenceIds: allEvidenceIds,
      ...(failureReason ? { reason: failureReason } : {}),
    },
    ...axeResults,
  ];

  const coverage: CoverageEntry[] = [
    {
      targetId: baseUrl,
      ruleId: `${RULE_JOURNEY_STEP}.${plan.journey.id}`,
      environment,
      planned: true,
      outcome: journeyOutcome,
      ...(failureReason ? { reason: failureReason } : {}),
    },
    ...axeCoverage,
  ];

  const findings: Finding[] = [...axeFindings];
  if (failedStep) {
    findings.push({
      observationId: `obs-${runId}-journey-${failedStep.stepId}`,
      ruleId: `${RULE_JOURNEY_STEP}.${plan.journey.id}`,
      ruleVersion: EXPERIENCE_RULE_VERSION,
      targetId: baseUrl,
      location: { url: baseUrl },
      environment,
      severity: 'high',
      confidence: 'high',
      verification: 'verified',
      lifecycle: 'open',
      evidenceIds:
        failedStep.evidenceIds.length > 0
          ? [...failedStep.evidenceIds]
          : [stepSummaryEv.id],
      expected: failedStep.expected,
      actual: failedStep.observed,
      remediation: `Inspect step '${failedStep.stepId}' (${failedStep.action}) and fix the underlying UI/accessibility defect.`,
    });
  }
  if (errorEvidence && !budgetSkippedStep) {
    findings.push({
      observationId: `obs-${runId}-journey-console-${plan.journey.id}`,
      ruleId: `${RULE_JOURNEY_STEP}.${plan.journey.id}`,
      ruleVersion: EXPERIENCE_RULE_VERSION,
      targetId: baseUrl,
      location: { url: baseUrl },
      environment,
      severity: 'medium',
      confidence: 'high',
      verification: 'verified',
      lifecycle: 'open',
      evidenceIds: [errorEvidence.id],
      expected: 'No uncaught page exceptions or console errors during the journey',
      actual: errorReason!,
      remediation: 'Inspect the redacted journey console evidence and fix the underlying page error.',
    });
  }

  if (includeScreenReaderChecklist) {
    findings.push(
      buildManualScreenReaderChecklist({
        runId,
        journeyId: plan.journey.id,
        targetId: baseUrl,
        url: baseUrl,
        environment,
        statesTested,
      }),
    );
  }

  return {
    journeyId: plan.journey.id,
    outcome: journeyOutcome,
    steps: stepRecords,
    results,
    findings,
    coverage,
    artifacts,
    ...(traceEvidence !== undefined ? { traceEvidence } : {}),
    traceNote,
  };
}

async function runSingleStep(
  planned: ValidatedJourneyStep,
  page: Parameters<typeof resolvePlaywrightLocator>[0],
  timeoutMs: number,
  recordStepEvidence: RecordExperienceEvidence,
  runAxe: (label: string) => Promise<void>,
): Promise<string> {
  const step = planned.step;

  switch (step.action) {
    case 'navigate': {
      const targetUrl = planned.resolvedUrl!;
      const res = await page.goto(targetUrl, {
        waitUntil: 'domcontentloaded',
        timeout: timeoutMs,
      });
      const status = res?.status() ?? null;
      if (status === null || status >= 400) {
        throw new Error(`Navigation to ${targetUrl} returned HTTP ${status}`);
      }
      return `Navigated to ${page.url()} (HTTP ${status})`;
    }

    case 'click': {
      const loc = resolvePlaywrightLocator(page, step.locator);
      await loc.click({ timeout: timeoutMs });
      return `Clicked target locator`;
    }

    case 'press': {
      if (step.locator) {
        const loc = resolvePlaywrightLocator(page, step.locator);
        await loc.press(step.key, { timeout: timeoutMs });
      } else {
        await page.keyboard.press(step.key);
      }
      return `Pressed key '${step.key}'`;
    }

    case 'assert-visible': {
      const loc = resolvePlaywrightLocator(page, step.locator);
      await loc.waitFor({ state: 'visible', timeout: timeoutMs });
      return 'Target locator is visible';
    }

    case 'assert-hidden': {
      const loc = resolvePlaywrightLocator(page, step.locator);
      await loc.waitFor({ state: 'hidden', timeout: timeoutMs });
      return 'Target locator is hidden';
    }

    case 'assert-text': {
      const loc = resolvePlaywrightLocator(page, step.locator);
      await loc.waitFor({ state: 'visible', timeout: timeoutMs });
      const actualText = (await loc.textContent({ timeout: timeoutMs })) ?? '';
      const matched = step.exact
        ? actualText.trim() === step.text
        : actualText.includes(step.text);
      if (!matched) {
        throw new Error(
          `Expected text "${step.text}", observed "${actualText.trim()}"`,
        );
      }
      return `Observed matching text "${actualText.trim()}"`;
    }

    case 'assert-focus': {
      const loc = resolvePlaywrightLocator(page, step.locator);
      await loc.waitFor({ state: 'visible', timeout: timeoutMs });
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        if (await isLocatorFocused(loc)) {
          return 'Target locator has keyboard focus';
        }
        await page.waitForTimeout(25);
      }
      throw new Error('Target locator did not receive keyboard focus within timeout');
    }

    case 'capture': {
      const buf = await page.screenshot({ fullPage: step.fullPage ?? false });
      const ev = await recordStepEvidence({
        kind: 'screenshot',
        mime: 'image/png',
        content: buf,
        source: 'experience-auditor',
        sourceVersion: EXPERIENCE_RULE_VERSION,
        hint: `capture-${step.label ?? planned.stepId}`,
      });
      return `Captured screenshot ${ev.relativeKey}`;
    }

    case 'wait': {
      await page.waitForTimeout(step.durationMs);
      return `Waited ${step.durationMs} ms`;
    }

    case 'wait-for-load': {
      await page.waitForLoadState('load', { timeout: timeoutMs });
      return 'Browser load state reached';
    }

    case 'axe-check': {
      const label = step.label ?? planned.stepId;
      await runAxe(label);
      return `Stateful axe-core check '${label}' passed`;
    }

    case 'fill': {
      const loc = resolvePlaywrightLocator(page, step.locator);
      await loc.fill(step.value, { timeout: timeoutMs });
      return `Filled target locator`;
    }

    case 'select': {
      const loc = resolvePlaywrightLocator(page, step.locator);
      await loc.selectOption(step.value, { timeout: timeoutMs });
      return `Selected option in target locator`;
    }
  }
}
