import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import {
  EXIT_CODES,
  computeExitCode,
  runAudit,
  type Auditor,
} from '../packages/core/dist/index.js';
import { startFixtureServer } from '../fixtures/web/server.mjs';

const tempDirs: string[] = [];
const serverCleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  await Promise.all(serverCleanups.splice(0).map((fn) => fn()));
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
  );
});

async function makeTempArtifactsDir() {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'owerva-runner-'));
  tempDirs.push(dir);
  return dir;
}

function makeConfig(origin: string, extra: Record<string, unknown> = {}) {
  return loadConfigFromString(
    JSON.stringify({
      version: 1,
      profile: 'quick',
      target: { baseUrl: `${origin}/good` },
      scope: {
        mode: 'fixture',
        allowedOrigins: [origin],
      },
      ...extra,
    }),
    { format: 'json' },
  );
}

describe('audit runner lifecycle, resilience, and cleanup', () => {
  it('analyzes saved observations after a network budget stop while skipping network auditors', async () => {
    const artifactsRoot = await makeTempArtifactsDir();
    const executed: string[] = [];
    const makeAuditor = (id: string, analyzeAfterStop = false): Auditor => ({
      id,
      version: '1.0.0',
      canAnalyzeAfterBudgetExhaustion: analyzeAfterStop,
      plan: (ctx) => [{
        ruleId: `${id}.rule`,
        ruleVersion: '1.0.0',
        targetId: ctx.targetUrl,
        environment: { browser: 'chromium', viewport: { width: 375, height: 812 } },
      }],
      run: async (ctx) => {
        executed.push(id);
        if (id === 'navigation') ctx.budget.cancel('Request ceiling reached');
        return {
          runId: ctx.runId,
          results: [{
            ruleId: `${id}.rule`,
            ruleVersion: '1.0.0',
            targetId: ctx.targetUrl,
            outcome: 'passed',
            evidenceIds: [],
          }],
          findings: [],
          coverage: [],
          artifacts: [],
        };
      },
    });

    const output = await runAudit({
      resolvedConfig: makeConfig('http://127.0.0.1:4173'),
      auditors: [
        makeAuditor('navigation'),
        makeAuditor('compatibility', true),
        makeAuditor('network-check'),
      ],
      artifactsRoot,
    });

    expect(executed).toEqual(['navigation', 'compatibility']);
    expect(output.result.results.map((result) => [result.ruleId, result.outcome])).toEqual([
      ['navigation.rule', 'passed'],
      ['compatibility.rule', 'passed'],
      ['network-check.rule', 'not-tested'],
    ]);
    expect(output.events.some((event) => event.message.includes('Request ceiling reached'))).toBe(true);
  });

  it('completes a fixture stub run, writes atomic artifacts, and emits sequential events', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    serverCleanups.push(fixture.close);
    const artifactsRoot = await makeTempArtifactsDir();

    const output = await runAudit({
      resolvedConfig: makeConfig(fixture.origin, {
        auditors: ['responsive', 'http'],
      }),
      artifactsRoot,
    });

    expect(output.run.state).toBe('completed');
    expect(output.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(output.isStubCoverageOnly).toBe(false);
    expect(output.result.results[0]?.outcome).toBe('passed');

    // Requested real auditors are marked not-tested, never passed
    const unimplemented = output.result.coverage.filter((c) => !c.planned);
    expect(unimplemented.length).toBeGreaterThan(0);
    for (const entry of unimplemented) {
      expect(entry.outcome).toBe('not-tested');
    }

    // Sequential event numbers
    expect(output.events.map((e) => e.seq)).toEqual(
      output.events.map((_, idx) => idx),
    );

    // Persisted artifacts exist and parse cleanly
    const manifest = JSON.parse(
      await readFile(path.join(output.artifactDir, 'manifest.json'), 'utf8'),
    );
    const results = JSON.parse(
      await readFile(path.join(output.artifactDir, 'results.json'), 'utf8'),
    );
    expect(manifest.state).toBe('completed');
    expect(results.runId).toBe(output.run.runId);
  }, 30_000);

  it('handles auditor timeout, aborts work, and runs resource cleanup', async () => {
    const artifactsRoot = await makeTempArtifactsDir();
    let cleanedUp = false;

    const slowAuditor: Auditor = {
      id: 'slow-test',
      version: '1.0.0',
      plan: (ctx) => [
        {
          ruleId: 'slow.rule',
          ruleVersion: '1.0.0',
          targetId: ctx.targetUrl,
          environment: {
            browser: 'chromium',
            viewport: { width: 375, height: 812 },
          },
        },
      ],
      run: (ctx, signal) =>
        new Promise((_resolve, reject) => {
          ctx.registerResourceCleanup(() => {
            cleanedUp = true;
          });
          signal.addEventListener('abort', () => {
            reject(new Error('Aborted due to timeout'));
          });
        }),
    };

    const output = await runAudit({
      resolvedConfig: makeConfig('http://127.0.0.1:4173'),
      auditors: [slowAuditor],
      artifactsRoot,
      auditorTimeoutMs: 40,
    });

    expect(cleanedUp).toBe(true);
    expect(output.run.state).toBe('failed');
    expect(output.exitCode).toBe(EXIT_CODES.INFRA_OR_INCOMPLETE);
    expect(output.result.results[0]?.outcome).toBe('scanner-error');
  });

  it('rejects malformed adapter output and preserves prior successful auditor results', async () => {
    const artifactsRoot = await makeTempArtifactsDir();
    let cleanupCount = 0;

    const goodAuditor: Auditor = {
      id: 'good-test',
      version: '1.0.0',
      plan: (ctx) => [
        {
          ruleId: 'good.rule',
          ruleVersion: '1.0.0',
          targetId: ctx.targetUrl,
          environment: {
            browser: 'chromium',
            viewport: { width: 375, height: 812 },
          },
        },
      ],
      run: async (ctx) => {
        ctx.registerResourceCleanup(() => {
          cleanupCount += 1;
        });
        return {
          runId: ctx.runId,
          results: [
            {
              ruleId: 'good.rule',
              ruleVersion: '1.0.0',
              targetId: ctx.targetUrl,
              outcome: 'passed',
              evidenceIds: [],
            },
          ],
          findings: [],
          coverage: [
            {
              targetId: ctx.targetUrl,
              ruleId: 'good.rule',
              environment: {
                browser: 'chromium',
                viewport: { width: 375, height: 812 },
              },
              planned: true,
              outcome: 'passed',
            },
          ],
          artifacts: [],
        };
      },
    };

    const malformedAuditor: Auditor = {
      id: 'bad-test',
      version: '1.0.0',
      plan: (ctx) => [
        {
          ruleId: 'bad.rule',
          ruleVersion: '1.0.0',
          targetId: ctx.targetUrl,
          environment: {
            browser: 'chromium',
            viewport: { width: 375, height: 812 },
          },
        },
      ],
      run: async () => {
        // Malformed: invalid outcome and unexpected field
        return { unexpected: true } as never;
      },
    };

    const output = await runAudit({
      resolvedConfig: makeConfig('http://127.0.0.1:4173'),
      auditors: [goodAuditor, malformedAuditor],
      artifactsRoot,
    });

    expect(cleanupCount).toBe(1);
    expect(output.run.state).toBe('partial');
    expect(output.exitCode).toBe(EXIT_CODES.INFRA_OR_INCOMPLETE);
    expect(output.result.results).toHaveLength(2);
    expect(output.result.results[0]?.outcome).toBe('passed');
    expect(output.result.results[1]?.outcome).toBe('scanner-error');
  });

  it('preserves partial output on cancellation and returns exit code 130', async () => {
    const artifactsRoot = await makeTempArtifactsDir();
    const controller = new AbortController();
    let cleanedUp = false;

    const firstAuditor: Auditor = {
      id: 'first-test',
      version: '1.0.0',
      plan: (ctx) => [
        {
          ruleId: 'first.rule',
          ruleVersion: '1.0.0',
          targetId: ctx.targetUrl,
          environment: {
            browser: 'chromium',
            viewport: { width: 375, height: 812 },
          },
        },
      ],
      run: async (ctx) => {
        ctx.registerResourceCleanup(() => {
          cleanedUp = true;
        });
        return {
          runId: ctx.runId,
          results: [
            {
              ruleId: 'first.rule',
              ruleVersion: '1.0.0',
              targetId: ctx.targetUrl,
              outcome: 'passed',
              evidenceIds: [],
            },
          ],
          findings: [],
          coverage: [],
          artifacts: [],
        };
      },
    };

    const secondAuditor: Auditor = {
      id: 'second-test',
      version: '1.0.0',
      plan: (ctx) => [
        {
          ruleId: 'second.rule',
          ruleVersion: '1.0.0',
          targetId: ctx.targetUrl,
          environment: {
            browser: 'chromium',
            viewport: { width: 375, height: 812 },
          },
        },
      ],
      run: async () => {
        controller.abort(new Error('User cancelled'));
        throw new Error('Cancelled during second auditor');
      },
    };

    const output = await runAudit({
      resolvedConfig: makeConfig('http://127.0.0.1:4173'),
      auditors: [firstAuditor, secondAuditor],
      artifactsRoot,
      signal: controller.signal,
    });

    expect(cleanedUp).toBe(true);
    expect(output.run.state).toBe('cancelled');
    expect(output.exitCode).toBe(EXIT_CODES.CANCELLED);
    expect(output.result.results[0]?.outcome).toBe('passed');
    expect(output.result.results[1]?.outcome).toBe('not-tested');

    const saved = JSON.parse(
      await readFile(path.join(output.artifactDir, 'results.json'), 'utf8'),
    );
    expect(saved.results).toHaveLength(2);
  });

  it('enforces exit code precedence: cancel > invalid > incomplete > fail > success', () => {
    const emptyResult = {
      runId: 'r1',
      results: [],
      findings: [],
      coverage: [],
      artifacts: [],
    };
    expect(
      computeExitCode({
        runState: 'cancelled',
        invalidConfig: true,
        result: emptyResult,
      }),
    ).toBe(130);
    expect(
      computeExitCode({
        runState: 'failed',
        invalidConfig: true,
        result: emptyResult,
      }),
    ).toBe(2);
    expect(
      computeExitCode({
        runState: 'completed',
        result: {
          ...emptyResult,
          results: [
            {
              ruleId: 'r',
              ruleVersion: '1.0.0',
              targetId: 't',
              outcome: 'failed',
              evidenceIds: ['e1'],
            },
          ],
          coverage: [
            {
              targetId: 't',
              ruleId: 'r2',
              environment: {
                browser: 'chromium',
                viewport: { width: 375, height: 812 },
              },
              planned: true,
              outcome: 'not-tested',
              reason: 'incomplete',
            },
          ],
        },
      }),
    ).toBe(3);
    expect(
      computeExitCode({
        runState: 'completed',
        result: {
          ...emptyResult,
          results: [
            {
              ruleId: 'r',
              ruleVersion: '1.0.0',
              targetId: 't',
              outcome: 'failed',
              evidenceIds: ['e1'],
            },
          ],
        },
      }),
    ).toBe(1);
    expect(
      computeExitCode({
        runState: 'completed',
        result: emptyResult,
      }),
    ).toBe(0);
  });
});
