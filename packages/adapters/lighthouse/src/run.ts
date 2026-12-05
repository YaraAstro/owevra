import { access, mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { Environment } from '@owerva/schema';
import {
  connectChromiumOverCDP,
  fulfillPinnedBrowserRoute,
  type BrokerFetch,
} from '@owerva/browser';
import {
  defaultDnsResolver,
  evaluateScopePolicy,
  validateResolvedAddress,
  type BudgetTracker,
  type DnsResolver,
  type ScopePolicy,
} from '@owerva/scope';
import { launch as launchChrome, type LaunchedChrome } from 'chrome-launcher';
import lighthouse from 'lighthouse';
import {
  computeMedianAndSpread,
  normalizeLighthouseLhr,
  type NormalizedLighthouseOutput,
} from './normalize.js';

export interface ChromeLauncherAdapter {
  launch(options: {
    chromePath?: string;
    userDataDir: string;
    chromeFlags: string[];
  }): Promise<Pick<LaunchedChrome, 'port' | 'kill'>>;
}

export type LighthouseRunnerFn = (
  url: string,
  flags: {
    port: number;
    output: 'json';
    logLevel: 'error';
    onlyCategories: string[];
  },
) => Promise<{ lhr: unknown } | undefined>;

export interface RunLighthouseAuditOptions {
  readonly runId: string;
  readonly targetUrl: string;
  readonly environment: Environment;
  readonly policy: ScopePolicy | null | undefined;
  readonly budget: BudgetTracker;
  readonly resolver?: DnsResolver;
  /** Required for contained non-fixture Chrome requests. */
  readonly brokerFetch?: BrokerFetch;
  readonly chromePath?: string;
  readonly timeoutMs?: number;
  readonly runs?: number;
  readonly chromeLauncher?: ChromeLauncherAdapter;
  readonly lighthouseRunner?: LighthouseRunnerFn;
  readonly recordEvidence: (input: {
    readonly kind: 'metrics';
    readonly mime: string;
    readonly content: string;
    readonly source: string;
    readonly sourceVersion: string;
    readonly hint?: string;
  }) => Promise<{ id: string }>;
  readonly signal?: AbortSignal;
}

export type RunLighthouseAuditResult =
  | {
      readonly outcome: 'completed';
      readonly normalized: NormalizedLighthouseOutput;
      readonly rawEvidenceIds: readonly string[];
      readonly metricSpreads: Readonly<
        Record<string, { median: number; min: number; max: number; spread: number }>
      >;
    }
  | {
      readonly outcome: 'not-tested' | 'scanner-error';
      readonly reason: string;
    };

const DEFAULT_TIMEOUT_MS = 45_000;

function paceBrokerRequests(brokerFetch: BrokerFetch): BrokerFetch {
  let nextStart = Date.now() + 1_000;
  let queue = Promise.resolve();
  return async (request) => {
    const turn = queue.then(async () => {
      if (request.signal.aborted) throw request.signal.reason ?? new Error('Lighthouse request cancelled');
      const delay = Math.max(0, nextStart - Date.now());
      if (delay > 0) {
        await new Promise<void>((resolve, reject) => {
          const timer = setTimeout(() => {
            request.signal.removeEventListener('abort', onAbort);
            resolve();
          }, delay);
          const onAbort = () => {
            clearTimeout(timer);
            reject(request.signal.reason ?? new Error('Lighthouse request cancelled'));
          };
          request.signal.addEventListener('abort', onAbort, { once: true });
        });
      }
      if (request.signal.aborted) throw request.signal.reason ?? new Error('Lighthouse request cancelled');
      nextStart = Date.now() + 125;
    });
    queue = turn.catch(() => {});
    await turn;
    return brokerFetch(request);
  };
}

const defaultChromeLauncher: ChromeLauncherAdapter = {
  launch: (opts) =>
    launchChrome({
      ...(opts.chromePath ? { chromePath: opts.chromePath } : {}),
      userDataDir: opts.userDataDir,
      chromeFlags: opts.chromeFlags,
    }),
};

const defaultLighthouseRunner: LighthouseRunnerFn = async (url, flags) => {
  const result = await lighthouse(url, flags);
  return result ? { lhr: result.lhr } : undefined;
};

function redactLhrForStorage(lhr: unknown): string {
  if (typeof lhr !== 'object' || lhr === null) {
    return JSON.stringify(lhr);
  }
  const cloned = JSON.parse(JSON.stringify(lhr)) as Record<string, unknown>;
  if (typeof cloned.configSettings === 'object' && cloned.configSettings !== null) {
    const cs = cloned.configSettings as Record<string, unknown>;
    if ('extraHeaders' in cs) {
      cs.extraHeaders = '[REDACTED]';
    }
  }
  return JSON.stringify(cloned);
}

/**
 * Runs Lighthouse against an approved target in an isolated headless Chrome process.
 * Enforces scope policy, DNS/IP checks, budget ceilings, and guaranteed Chrome disposal.
 */
export async function runLighthouseAudit(
  options: RunLighthouseAuditOptions,
): Promise<RunLighthouseAuditResult> {
  const {
    runId,
    targetUrl,
    environment,
    policy,
    budget,
    resolver = defaultDnsResolver,
    brokerFetch,
    chromePath,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    runs = 1,
    chromeLauncher = defaultChromeLauncher,
    lighthouseRunner = defaultLighthouseRunner,
    recordEvidence,
    signal,
  } = options;

  if (!policy) {
    return {
      outcome: 'not-tested',
      reason: 'Scope policy unavailable for Lighthouse (fail closed)',
    };
  }

  if (signal?.aborted || budget.cancelled) {
    return {
      outcome: 'not-tested',
      reason: 'Aborted or budget exhausted before Lighthouse launch',
    };
  }

  const decision = evaluateScopePolicy(policy, targetUrl);
  if (!decision.allowed) {
    return {
      outcome: 'not-tested',
      reason: decision.reason,
    };
  }

  if (policy.mode !== 'fixture' && !brokerFetch) {
    return {
      outcome: 'not-tested',
      reason: 'Contained Lighthouse requires brokered Chrome routing',
    };
  }

  if (!brokerFetch) {
    try {
      const resolved = await resolver(decision.url.hostname);
      if (resolved.length === 0) {
        return {
          outcome: 'scanner-error',
          reason: `DNS resolution returned no addresses for '${decision.url.hostname}'`,
        };
      }
      for (const entry of resolved) {
        const addrCheck = validateResolvedAddress(entry.address, policy);
        if (!addrCheck.allowed) {
          return {
            outcome: 'not-tested',
            reason: addrCheck.reason,
          };
        }
      }
    } catch (err) {
      return {
        outcome: 'scanner-error',
        reason: `DNS resolution failed for '${decision.url.hostname}': ${
          err instanceof Error ? err.message : String(err)
        }`,
      };
    }
  }

  const runCount = Math.max(1, Math.min(3, runs));
  const rawEvidenceIds: string[] = [];
  const normalizedRuns: NormalizedLighthouseOutput[] = [];

  for (let i = 0; i < runCount; i += 1) {
    if (signal?.aborted || budget.cancelled) {
      return {
        outcome: 'not-tested',
        reason: 'Aborted or budget exhausted during Lighthouse execution',
      };
    }

    if (!brokerFetch) {
      const reqBudget = budget.reserveRequest('navigation');
      if (!reqBudget.allowed) {
        return {
          outcome: reqBudget.outcome,
          reason: reqBudget.reason,
        };
      }
    }

    if (chromePath) {
      try {
        await access(chromePath);
      } catch {
        return {
          outcome: 'scanner-error',
          reason: `Chrome executable not found at '${chromePath}'`,
        };
      }
    }

    const tempProfileDir = await mkdtemp(path.join(os.tmpdir(), 'owerva-lh-'));
    let chrome: Pick<LaunchedChrome, 'port' | 'kill'> | undefined;
    let routedBrowser: Awaited<ReturnType<typeof connectChromiumOverCDP>> | undefined;
    const blockedRequests: string[] = [];
    const pacedBrokerFetch = brokerFetch ? paceBrokerRequests(brokerFetch) : undefined;

    try {
      chrome = await chromeLauncher.launch({
        ...(chromePath ? { chromePath } : {}),
        userDataDir: tempProfileDir,
        chromeFlags: [
          '--headless=new',
          '--no-first-run',
          '--no-default-browser-check',
          '--disable-background-networking',
        ],
      });

      if (brokerFetch) {
        routedBrowser = await connectChromiumOverCDP(`http://127.0.0.1:${chrome.port}`);
        const context = routedBrowser.contexts()[0];
        if (!context) throw new Error('Chrome default context unavailable for broker routing');
        await context.route('**/*', async (route) => {
          await fulfillPinnedBrowserRoute(
            route,
            policy,
            budget,
            resolver,
            (reason) => blockedRequests.push(reason),
            undefined,
            pacedBrokerFetch,
          );
        });
      }

      const controller = new AbortController();
      const timer = setTimeout(() => {
        controller.abort(new Error(`Lighthouse timed out after ${timeoutMs}ms`));
      }, timeoutMs);

      const onAbort = () => controller.abort(signal?.reason);
      signal?.addEventListener('abort', onAbort, { once: true });

      let runnerResult: { lhr: unknown } | undefined;
      try {
        runnerResult = await Promise.race([
          lighthouseRunner(decision.normalized, {
            port: chrome.port,
            output: 'json',
            logLevel: 'error',
            onlyCategories: ['performance'],
          }),
          new Promise<never>((_resolve, reject) => {
            if (controller.signal.aborted) {
              reject(controller.signal.reason ?? new Error('Lighthouse aborted'));
              return;
            }
            controller.signal.addEventListener(
              'abort',
              () => reject(controller.signal.reason ?? new Error('Lighthouse aborted')),
              { once: true },
            );
          }),
        ]);
      } finally {
        clearTimeout(timer);
        signal?.removeEventListener('abort', onAbort);
      }

      if (!runnerResult || runnerResult.lhr === undefined) {
        return {
          outcome: 'scanner-error',
          reason: 'Lighthouse returned an empty LHR payload',
        };
      }

      if (blockedRequests.length > 0) {
        const budgetBlocks = blockedRequests.filter((reason) => /budget|duration|bytes|requests/i.test(reason)).length;
        return {
          outcome: 'not-tested',
          reason: `${blockedRequests.length} Chrome request(s) were blocked (${budgetBlocks} by budget); Lighthouse metrics would describe incomplete page loading`,
        };
      }

      const redactedJson = redactLhrForStorage(runnerResult.lhr);
      const byteCheck = budget.recordBytes(Buffer.byteLength(redactedJson, 'utf8'));
      if (!byteCheck.allowed) {
        return {
          outcome: byteCheck.outcome,
          reason: byteCheck.reason,
        };
      }

      const rawEv = await recordEvidence({
        kind: 'metrics',
        mime: 'application/json',
        content: redactedJson,
        source: 'lighthouse',
        sourceVersion: '1.0.0',
        hint: `lighthouse-run-${i + 1}`,
      });
      rawEvidenceIds.push(rawEv.id);

      const normalized = normalizeLighthouseLhr({
        runId,
        targetId: targetUrl,
        url: decision.normalized,
        environment,
        evidenceIds: [rawEv.id],
        rawLhr: runnerResult.lhr,
        ...(brokerFetch
          ? {
              unavailableMetrics: {
                'server-response-time': 'Brokered route fulfillment obscures remote TTFB',
              },
              measurementContext: 'Broker-routed single lab run; network timing is indicative.',
            }
          : {}),
      });
      normalizedRuns.push(normalized);
    } catch (err) {
      if (signal?.aborted) {
        return {
          outcome: 'not-tested',
          reason: 'Lighthouse aborted by cancellation signal',
        };
      }
      return {
        outcome: 'scanner-error',
        reason: `Lighthouse execution failed: ${
          err instanceof Error ? err.message : String(err)
        }`,
      };
    } finally {
      if (routedBrowser) await routedBrowser.close().catch(() => {});
      if (chrome) {
        await Promise.resolve(chrome.kill()).catch(() => {});
      }
      await rm(tempProfileDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }).catch(() => {});
    }
  }

  const metricSpreads: Record<
    string,
    { median: number; min: number; max: number; spread: number }
  > = {};
  const allMetricIds = new Set<string>();
  for (const run of normalizedRuns) {
    for (const id of Object.keys(run.metrics)) {
      allMetricIds.add(id);
    }
  }
  for (const metricId of allMetricIds) {
    const vals = normalizedRuns
      .map((r) => r.metrics[metricId]?.valueMsOrUnit)
      .filter((v): v is number => v !== undefined);
    if (vals.length > 0) {
      metricSpreads[metricId] = computeMedianAndSpread(vals);
    }
  }

  // Use median-closest or primary run's normalized output
  const primary = normalizedRuns[0]!;
  return {
    outcome: 'completed',
    normalized: primary,
    rawEvidenceIds,
    metricSpreads,
  };
}
