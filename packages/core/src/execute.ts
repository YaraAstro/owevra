import os from 'node:os';
import {
  AuditResult,
  type CoverageEntry,
  type Evidence,
  type Finding,
  type RunStage,
  type TestResult,
} from '@owerva/schema';
import type { Auditor, AuditorContext } from './auditor.js';
import type { AuditExecutionPlan } from './plan.js';

export interface ResourceProfile {
  readonly cpuCount: number;
  readonly totalMemoryBytes: number;
  readonly freeMemoryBytes: number;
  readonly processRssBytes: number;
}

export function measureResourceProfile(): ResourceProfile {
  return {
    cpuCount: Math.max(1, os.cpus().length),
    totalMemoryBytes: os.totalmem(),
    freeMemoryBytes: os.freemem(),
    processRssBytes: process.memoryUsage().rss,
  };
}

/**
 * Resolves bounded concurrency after measuring host CPU and free RAM.
 * Defaults to 1 (sequential execution) unless explicitly requested.
 */
export function resolveBoundedConcurrency(requestedConcurrency = 1): {
  readonly concurrency: number;
  readonly profile: ResourceProfile;
} {
  const profile = measureResourceProfile();
  if (!Number.isFinite(requestedConcurrency) || requestedConcurrency <= 1) {
    return { concurrency: 1, profile };
  }
  const minBytesPerWorker = 512 * 1024 * 1024;
  const ramCap = Math.max(
    1,
    Math.floor(profile.freeMemoryBytes / minBytesPerWorker),
  );
  const bounded = Math.max(
    1,
    Math.min(Math.floor(requestedConcurrency), profile.cpuCount, ramCap),
  );
  return { concurrency: bounded, profile };
}

async function runWithTimeout<T>(
  fn: () => Promise<T>,
  timeoutMs: number,
  signal: AbortSignal,
  onTimeout: () => void,
): Promise<T> {
  if (signal.aborted) {
    throw new Error('Operation cancelled');
  }

  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        onTimeout();
        reject(new Error(`Auditor timed out after ${timeoutMs}ms`));
      }
    }, timeoutMs);

    const onAbort = () => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error('Operation cancelled'));
      }
    };
    signal.addEventListener('abort', onAbort, { once: true });

    fn().then(
      (value) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          signal.removeEventListener('abort', onAbort);
          resolve(value);
        }
      },
      (err) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          signal.removeEventListener('abort', onAbort);
          reject(err);
        }
      },
    );
  });
}

export interface ExecutePlanInput {
  readonly plan: AuditExecutionPlan;
  readonly context: AuditorContext;
  readonly targetUrl: string;
  readonly effectiveTimeoutMs: number;
  readonly runController: AbortController;
  readonly concurrency?: number;
  readonly emitEvent: (stage: RunStage, message: string) => Promise<void>;
}

export interface ExecutePlanOutput {
  readonly results: TestResult[];
  readonly findings: Finding[];
  readonly coverage: CoverageEntry[];
  readonly artifacts: Evidence[];
  readonly hadAuditorFailure: boolean;
  readonly hadAuditorSuccess: boolean;
}

export async function executeAuditPlan(
  input: ExecutePlanInput,
): Promise<ExecutePlanOutput> {
  const {
    plan,
    context,
    targetUrl,
    effectiveTimeoutMs,
    runController,
    concurrency: requestedConcurrency = 1,
    emitEvent,
  } = input;

  const { concurrency, profile } =
    resolveBoundedConcurrency(requestedConcurrency);

  const collectedResults: TestResult[] = [];
  const collectedFindings: Finding[] = [];
  const collectedCoverage: CoverageEntry[] = [...plan.unimplementedCoverage];
  const collectedArtifacts: Evidence[] = [];
  let hadAuditorFailure = false;
  let hadAuditorSuccess = false;

  const executeSingleAuditor = async (auditor: Auditor): Promise<void> => {
    if (
      runController.signal.aborted ||
      (context.budget.cancelled && !auditor.canAnalyzeAfterBudgetExhaustion)
    ) {
      const planned = plan.plannedByAuditor.get(auditor.id) ?? [];
      for (const check of planned) {
        collectedResults.push({
          ruleId: check.ruleId,
          ruleVersion: check.ruleVersion,
          targetId: check.targetId,
          outcome: 'not-tested',
          evidenceIds: [],
          reason: 'Cancelled or budget exhausted before auditor execution',
        });
        collectedCoverage.push({
          targetId: check.targetId,
          ruleId: check.ruleId,
          environment: check.environment,
          planned: true,
          outcome: 'not-tested',
          reason: 'Cancelled or budget exhausted before auditor execution',
        });
      }
      return;
    }

    await emitEvent('audit', `Running auditor '${auditor.id}@${auditor.version}'`);
    const auditorController = new AbortController();
    const onRunAbort = () => auditorController.abort(runController.signal.reason);
    runController.signal.addEventListener('abort', onRunAbort, { once: true });

    try {
      const rawEnvelope = await runWithTimeout(
        () => auditor.run(context, auditorController.signal),
        effectiveTimeoutMs,
        auditorController.signal,
        () => {
          auditorController.abort(new Error(`Auditor '${auditor.id}' timed out`));
        },
      );

      const validated = AuditResult.parse(rawEnvelope);
      collectedResults.push(...validated.results);
      collectedFindings.push(...validated.findings);
      collectedCoverage.push(...validated.coverage);
      collectedArtifacts.push(...validated.artifacts);

      const hasSuccessResult = validated.results.some(
        (r) =>
          r.outcome === 'passed' ||
          r.outcome === 'failed' ||
          r.outcome === 'manual-review',
      );
      const hasErrorResult = validated.results.some(
        (r) => r.outcome === 'scanner-error',
      );

      if (hasSuccessResult || validated.results.length === 0) {
        hadAuditorSuccess = true;
      }
      if (hasErrorResult) {
        hadAuditorFailure = true;
      }
    } catch (err) {
      hadAuditorFailure = true;
      const message = err instanceof Error ? err.message : String(err);
      await emitEvent('audit', `Auditor '${auditor.id}' failed: ${message}`);

      const planned = plan.plannedByAuditor.get(auditor.id) ?? [];
      const fallbackOutcome = runController.signal.aborted
        ? 'not-tested'
        : 'scanner-error';
      if (planned.length > 0) {
        for (const check of planned) {
          collectedResults.push({
            ruleId: check.ruleId,
            ruleVersion: check.ruleVersion,
            targetId: check.targetId,
            outcome: fallbackOutcome,
            evidenceIds: [],
            reason: message,
          });
          collectedCoverage.push({
            targetId: check.targetId,
            ruleId: check.ruleId,
            environment: check.environment,
            planned: true,
            outcome: fallbackOutcome,
            reason: message,
          });
        }
      } else {
        collectedResults.push({
          ruleId: `${auditor.id}.execution`,
          ruleVersion: auditor.version,
          targetId: targetUrl,
          outcome: fallbackOutcome,
          evidenceIds: [],
          reason: message,
        });
      }
    } finally {
      runController.signal.removeEventListener('abort', onRunAbort);
    }
  };

  // Run navigation/discovery first so downstream auditors share observations.
  const navigationAuditors = plan.activeAuditors.filter(
    (a) => a.id === 'navigation',
  );
  const downstreamAuditors = plan.activeAuditors.filter(
    (a) => a.id !== 'navigation',
  );

  for (const navAuditor of navigationAuditors) {
    await executeSingleAuditor(navAuditor);
  }

  if (concurrency <= 1 || downstreamAuditors.length <= 1) {
    for (const auditor of downstreamAuditors) {
      await executeSingleAuditor(auditor);
    }
  } else {
    await emitEvent(
      'audit',
      `Executing ${downstreamAuditors.length} downstream auditor(s) with bounded concurrency=${concurrency} (cpus=${profile.cpuCount}, freeMemMB=${Math.round(profile.freeMemoryBytes / (1024 * 1024))})`,
    );
    let cursor = 0;
    const workers = Array.from(
      { length: Math.min(concurrency, downstreamAuditors.length) },
      async () => {
        while (cursor < downstreamAuditors.length) {
          const idx = cursor;
          cursor += 1;
          const auditor = downstreamAuditors[idx];
          if (auditor) {
            await executeSingleAuditor(auditor);
          }
        }
      },
    );
    await Promise.all(workers);
  }

  return {
    results: collectedResults,
    findings: collectedFindings,
    coverage: collectedCoverage,
    artifacts: collectedArtifacts,
    hadAuditorFailure,
    hadAuditorSuccess,
  };
}
