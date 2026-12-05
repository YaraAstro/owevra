import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  RULE_RELIABILITY_DELAY,
  RULE_RELIABILITY_DUPLICATE_PREVENTION,
  RULE_RELIABILITY_OFFLINE_ABORT,
  RULE_RELIABILITY_RETRY_RECOVERY,
  RULE_RELIABILITY_SERVER_500,
  runReliabilityAudit,
} from '../packages/auditors/reliability/dist/index.js';
import {
  approveBaseline,
  captureDeterministicScreenshot,
  compareVisualBuffers,
  createPendingBaseline,
  rejectBaseline,
  runVisualComparison,
  VISUAL_RULE_ID,
} from '../packages/auditors/visual/dist/index.js';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import { EvidenceStore } from '../packages/evidence/dist/index.js';
import { compareRuns } from '../packages/findings/dist/index.js';
import { BudgetTracker, createScopePolicy } from '../packages/scope/dist/index.js';
import { startFixtureServer } from '../fixtures/web/server.mjs';

const tempDirs: string[] = [];
const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  await Promise.all(cleanups.splice(0).map((fn) => fn()));
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
  );
});

async function makeTempDir() {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'owerva-vis-rel-'));
  tempDirs.push(dir);
  return dir;
}

function makeScope(origin: string, mode: 'fixture' | 'staging' = 'fixture') {
  const resolved = loadConfigFromString(
    JSON.stringify({
      version: 1,
      profile: 'fixture',
      target: { baseUrl: `${origin}/visual-clean` },
      scope: {
        mode,
        allowedOrigins: [origin],
      },
    }),
    { format: 'json' },
  );
  const policy = createScopePolicy(resolved.config)!;
  const budget = new BudgetTracker(resolved.config.scope);
  return { policy, budget };
}

describe('visual baselines and pixel comparison (@owerva/auditor-visual)', () => {
  it('refuses a blank page as a visual baseline candidate', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const capture = await captureDeterministicScreenshot({
      targetUrl: `${fixture.origin}/visual-blank`,
      scope: makeScope(fixture.origin),
      contentReadyTimeoutMs: 500,
    });
    expect(capture.outcome).toBe('scanner-error');
    if (capture.outcome !== 'completed') expect(capture.reason).toContain('waitForFunction');
  }, 20_000);

  it('never auto-promotes latest screenshot to baseline and tracks approval/rejection audit history', async () => {
    const dir = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-pending', runRoot: dir });
    const fakePng = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);

    const pending = createPendingBaseline({
      baselineId: 'base-1',
      approvedRunId: 'run-0',
      target: 'http://127.0.0.1:4173/visual-clean',
      scenario: 'clean',
      state: 'default',
      browser: 'chromium',
      browserVersion: '130.0',
      viewport: { width: 1280, height: 720 },
      captureBuffer: fakePng,
    });
    expect(pending.approval.status).toBe('pending');
    expect(pending.autoPromoted).toBe(false);

    // Unapproved pending baseline must not be used
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const scope = makeScope(fixture.origin);

    const blocked = await runVisualComparison({
      runId: 'run-pending',
      targetUrl: `${fixture.origin}/visual-clean`,
      scenario: 'clean',
      state: 'default',
      scope,
      baseline: pending,
      baselineBuffer: fakePng,
      recordEvidence: (ev) => store.put(ev),
    });
    expect(blocked.outcome).toBe('not-tested');
    expect(blocked.results[0]?.outcome).toBe('not-tested');

    // Reject records audit history without approving
    const rejected = rejectBaseline({
      baseline: pending,
      actor: 'reviewer@example.com',
      reason: 'Unintended spacing shift',
    });
    expect(rejected.approval.status).toBe('rejected');
    expect(rejected.approval.history).toHaveLength(1);
    expect(rejected.approval.history[0]?.action).toBe('rejected');

    // Approve records audit history and sets autoPromoted=false
    const approved = approveBaseline({
      baseline: rejected,
      actor: 'lead@example.com',
      reason: 'Design system v2 approved',
    });
    expect(approved.approval.status).toBe('approved');
    expect(approved.autoPromoted).toBe(false);
    expect(approved.approval.history).toHaveLength(2);
    expect(approved.approval.history[1]?.action).toBe('approved');
  });

  it('runs three comparable fixture captures on clean control within tolerance', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const dir = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-clean', runRoot: dir });
    const scope = makeScope(fixture.origin);

    const first = await captureDeterministicScreenshot({
      targetUrl: `${fixture.origin}/visual-clean`,
      scenario: 'clean-control',
      state: 'loaded',
      scope,
      viewport: { width: 800, height: 600 },
    });
    expect(first.outcome).toBe('completed');
    if (first.outcome !== 'completed') return;

    const baseline = approveBaseline({
      baseline: createPendingBaseline({
        baselineId: 'base-clean',
        approvedRunId: 'run-base',
        target: `${fixture.origin}/visual-clean`,
        scenario: 'clean-control',
        state: 'loaded',
        browser: 'chromium',
        browserVersion: first.browserVersion,
        viewport: { width: 800, height: 600 },
        captureBuffer: first.buffer,
      }),
      actor: 'qa@example.com',
      reason: 'Initial clean control baseline',
    });

    for (let i = 1; i <= 3; i += 1) {
      const res = await runVisualComparison({
        runId: `run-clean-${i}`,
        targetUrl: `${fixture.origin}/visual-clean`,
        scenario: 'clean-control',
        state: 'loaded',
        scope,
        baseline,
        baselineBuffer: first.buffer,
        viewport: { width: 800, height: 600 },
        recordEvidence: (ev) => store.put(ev),
      });
      expect(res.outcome).toBe('passed');
      expect(res.comparisonSummary.comparable).toBe(true);
      expect(res.comparisonSummary.changedPixelRatio).toBeLessThanOrEqual(0.001);
      expect(res.findings).toHaveLength(0);
    }
  }, 30_000);

  it('marks different dimensions as incomparable without running pixel diff', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const dir = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-incomp', runRoot: dir });
    const scope = makeScope(fixture.origin);

    const baseCap = await captureDeterministicScreenshot({
      targetUrl: `${fixture.origin}/visual-clean`,
      scenario: 'clean-control',
      state: 'default',
      scope,
      viewport: { width: 1280, height: 720 },
    });
    expect(baseCap.outcome).toBe('completed');
    if (baseCap.outcome !== 'completed') return;

    const baseline = approveBaseline({
      baseline: createPendingBaseline({
        baselineId: 'base-1280',
        approvedRunId: 'run-1280',
        target: `${fixture.origin}/visual-clean`,
        scenario: 'clean-control',
        state: 'default',
        browser: 'chromium',
        browserVersion: baseCap.browserVersion,
        viewport: { width: 1280, height: 720 },
        captureBuffer: baseCap.buffer,
      }),
      actor: 'qa@example.com',
      reason: '1280x720 baseline',
    });

    const res = await runVisualComparison({
      runId: 'run-800',
      targetUrl: `${fixture.origin}/visual-clean`,
      scenario: 'clean-control',
      state: 'default',
      scope,
      baseline,
      baselineBuffer: baseCap.buffer,
      viewport: { width: 800, height: 600 },
      recordEvidence: (ev) => store.put(ev),
    });

    expect(res.outcome).toBe('incomparable');
    expect(res.comparisonSummary.comparable).toBe(false);
    expect(res.comparisonSummary.incomparabilityReasons.length).toBeGreaterThan(0);
    expect(res.results[0]?.outcome).toBe('not-tested');

    // Direct buffer dimension check even if settings match
    const smallCap = await captureDeterministicScreenshot({
      targetUrl: `${fixture.origin}/visual-clean`,
      scenario: 'clean-control',
      state: 'default',
      scope,
      viewport: { width: 800, height: 600 },
    });
    expect(smallCap.outcome).toBe('completed');
    if (smallCap.outcome === 'completed') {
      const direct = compareVisualBuffers({
        baselineBuffer: baseCap.buffer,
        actualBuffer: smallCap.buffer,
        baselineSettings: baseCap.settings,
        actualSettings: baseCap.settings,
      });
      expect(direct.status).toBe('incomparable');
    }
  }, 30_000);

  it('masks dynamic regions before diff while preserving unmasked original evidence', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const dir = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-dyn', runRoot: dir });
    const scope = makeScope(fixture.origin);

    const first = await captureDeterministicScreenshot({
      targetUrl: `${fixture.origin}/visual-dynamic`,
      scenario: 'dynamic',
      state: 'default',
      scope,
      viewport: { width: 800, height: 600 },
    });
    expect(first.outcome).toBe('completed');
    if (first.outcome !== 'completed') return;

    const unmaskedBaseline = approveBaseline({
      baseline: createPendingBaseline({
        baselineId: 'base-dyn-unmasked',
        approvedRunId: 'run-dyn-0',
        target: `${fixture.origin}/visual-dynamic`,
        scenario: 'dynamic',
        state: 'default',
        browser: 'chromium',
        browserVersion: first.browserVersion,
        viewport: { width: 800, height: 600 },
        captureBuffer: first.buffer,
      }),
      actor: 'qa@example.com',
      reason: 'Dynamic unmasked baseline',
    });

    const unmaskedRun = await runVisualComparison({
      runId: 'run-dyn-1',
      targetUrl: `${fixture.origin}/visual-dynamic`,
      scenario: 'dynamic',
      state: 'default',
      scope,
      baseline: unmaskedBaseline,
      baselineBuffer: first.buffer,
      viewport: { width: 800, height: 600 },
      recordEvidence: (ev) => store.put(ev),
    });
    expect(unmaskedRun.outcome).toBe('manual-review');

    // Now mask #dynamic-region
    const maskedBaseline = approveBaseline({
      baseline: createPendingBaseline({
        baselineId: 'base-dyn-masked',
        approvedRunId: 'run-dyn-0',
        target: `${fixture.origin}/visual-dynamic`,
        scenario: 'dynamic',
        state: 'default',
        browser: 'chromium',
        browserVersion: first.browserVersion,
        viewport: { width: 800, height: 600 },
        maskConfig: {
          selectors: ['#dynamic-region'],
          reason: 'Dynamic counter and timestamp region',
        },
        captureBuffer: first.buffer,
      }),
      actor: 'qa@example.com',
      reason: 'Dynamic masked baseline',
    });

    const maskedRun = await runVisualComparison({
      runId: 'run-dyn-2',
      targetUrl: `${fixture.origin}/visual-dynamic`,
      scenario: 'dynamic',
      state: 'default',
      scope,
      baseline: maskedBaseline,
      baselineBuffer: first.buffer,
      viewport: { width: 800, height: 600 },
      recordEvidence: (ev) => store.put(ev),
    });
    expect(maskedRun.outcome).toBe('passed');
    expect(maskedRun.comparisonSummary.coverage?.maskedPixels).toBeGreaterThan(0);
    expect(maskedRun.comparisonSummary.coverage?.changedPixels).toBe(0);

    // Original before/after evidence retained unmasked on disk
    const storedAfterKey = maskedRun.comparisonSummary.screenshots.after!;
    const storedAfterBytes = await readFile(path.join(dir, storedAfterKey));
    expect(storedAfterBytes.equals(maskedRun.actualCapture!.buffer)).toBe(true);
  }, 30_000);

  it('flags seeded fixture regression as evidence-backed manual-review and allows approving design change into new baseline', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const dir = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-reg', runRoot: dir });
    const scope = makeScope(fixture.origin);

    const cleanCap = await captureDeterministicScreenshot({
      targetUrl: `${fixture.origin}/visual-clean`,
      scenario: 'checkout-card',
      state: 'default',
      scope,
      viewport: { width: 800, height: 600 },
    });
    expect(cleanCap.outcome).toBe('completed');
    if (cleanCap.outcome !== 'completed') return;

    const baseline = approveBaseline({
      baseline: createPendingBaseline({
        baselineId: 'base-card',
        approvedRunId: 'run-card-1',
        target: `${fixture.origin}/visual-clean`,
        scenario: 'checkout-card',
        state: 'default',
        browser: 'chromium',
        browserVersion: cleanCap.browserVersion,
        viewport: { width: 800, height: 600 },
        captureBuffer: cleanCap.buffer,
      }),
      actor: 'qa@example.com',
      reason: 'Approved card baseline',
    });

    const regRun = await runVisualComparison({
      runId: 'run-card-2',
      targetUrl: `${fixture.origin}/visual-clean`,
      scenario: 'checkout-card',
      state: 'default',
      scope,
      baseline,
      baselineBuffer: cleanCap.buffer,
      viewport: { width: 800, height: 600 },
      preparePage: async (page) => {
        await page.addStyleTag({ content: '.btn{margin-top:24px!important;background:#b91c1c!important}' });
      },
      recordEvidence: (ev) => store.put(ev),
    });

    // Flagged for review, NOT auto-labeled defect
    expect(regRun.outcome).toBe('manual-review');
    expect(regRun.findings).toHaveLength(1);
    expect(regRun.findings[0]?.verification).toBe('manual-review');
    expect(regRun.findings[0]?.evidenceIds.length).toBeGreaterThanOrEqual(3);
    expect(regRun.comparisonSummary.screenshots.before).toBeDefined();
    expect(regRun.comparisonSummary.screenshots.after).toBeDefined();
    expect(regRun.comparisonSummary.screenshots.diff).toBeDefined();
    expect(regRun.comparisonSummary.state).toBe('default');
    expect(regRun.comparisonSummary.coverage?.changedPixels).toBeGreaterThan(0);

    // Extend comparison output with visualComparisons, scenario state, coverage, comparableSettings
    const comparisonReport = compareRuns({
      baseline: {
        runId: 'run-card-1',
        results: [],
        findings: [],
        coverage: [],
        artifacts: [],
      },
      latest: {
        runId: 'run-card-2',
        results: [...regRun.results],
        findings: [...regRun.findings],
        coverage: [...regRun.coverage],
        artifacts: [...regRun.artifacts],
      },
      baselineMeta: {
        runId: 'run-card-1',
        settings: {
          browsers: ['chromium'],
          viewports: [{ width: 800, height: 600 }],
          scale: 1,
          locale: 'en-US',
          timezoneId: 'UTC',
        },
      },
      latestMeta: {
        runId: 'run-card-2',
        settings: {
          browsers: ['chromium'],
          viewports: [{ width: 800, height: 600 }],
          scale: 1,
          locale: 'en-US',
          timezoneId: 'UTC',
        },
      },
      visualComparisons: [regRun.comparisonSummary],
    });
    expect(comparisonReport.comparable).toBe(true);
    expect(comparisonReport.coverage.manualReview).toBe(1);
    expect(comparisonReport.visualComparisons?.[0]?.screenshots.diff).toBeDefined();
    expect(comparisonReport.visualComparisons?.[0]?.state).toBe('default');

    // Approve design change -> new baseline
    const newBaseline = approveBaseline({
      baseline,
      actor: 'designer@example.com',
      reason: 'Approved red CTA redesign',
      newCaptureBuffer: regRun.actualCapture!.buffer,
      newRunId: 'run-card-2',
    });
    expect(newBaseline.captureHash).toBe(regRun.actualCapture!.captureHash);
    expect(newBaseline.approval.history).toHaveLength(2);

    const postApproval = await runVisualComparison({
      runId: 'run-card-3',
      targetUrl: `${fixture.origin}/visual-clean`,
      scenario: 'checkout-card',
      state: 'default',
      scope,
      baseline: newBaseline,
      baselineBuffer: regRun.actualCapture!.buffer,
      viewport: { width: 800, height: 600 },
      preparePage: async (page) => {
        await page.addStyleTag({ content: '.btn{margin-top:24px!important;background:#b91c1c!important}' });
      },
      recordEvidence: (ev) => store.put(ev),
    });
    expect(postApproval.outcome).toBe('passed');
    expect(postApproval.results[0]?.ruleId).toBe(VISUAL_RULE_ID);
  }, 30_000);
});

describe('fixture-only network fault simulation (@owerva/auditor-reliability)', () => {
  it('simulates delayed response, controlled 500, offline abort, retry recovery, and gated duplicate prevention', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const dir = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-rel-1', runRoot: dir });
    const scope = makeScope(fixture.origin, 'fixture');

    const res = await runReliabilityAudit({
      runId: 'run-rel-1',
      targetUrl: `${fixture.origin}/resilience`,
      scope,
      scenarios: [
        {
          id: 'delay',
          kind: 'delayed-response',
          endpointPath: '/api/fixture-items',
          delayMs: 120,
          loadingSelector: '#loading-state',
          successSelector: '#loaded-state',
          errorSelector: '#error-state',
          expectedSuccessText: 'Mock Alpha',
        },
        {
          id: 'err-500',
          kind: 'controlled-500',
          endpointPath: '/api/fixture-items',
          loadingSelector: '#loading-state',
          successSelector: '#loaded-state',
          errorSelector: '#error-state',
          expectedErrorText: 'HTTP 500',
        },
        {
          id: 'offline',
          kind: 'offline-abort',
          endpointPath: '/api/fixture-items',
          loadingSelector: '#loading-state',
          successSelector: '#loaded-state',
          errorSelector: '#error-state',
          expectedErrorText: 'Failed to load items',
        },
        {
          id: 'retry',
          kind: 'retry-recovery',
          endpointPath: '/api/fixture-items',
          loadingSelector: '#loading-state',
          successSelector: '#loaded-state',
          errorSelector: '#error-state',
          retrySelector: '#retry-btn',
          expectedSuccessText: 'Recovered Alpha',
        },
        {
          id: 'dup-blocked',
          kind: 'duplicate-prevention',
          endpointPath: '/api/fixture-submit',
          loadingSelector: '#loading-state',
          successSelector: '#loaded-state',
          errorSelector: '#error-state',
          allowSyntheticWrite: false,
          permissionReviewed: false,
        },
        {
          id: 'dup-permitted',
          kind: 'duplicate-prevention',
          endpointPath: '/api/fixture-submit',
          cleanupEndpointPath: '/api/fixture-reset',
          loadingSelector: '#loading-state',
          successSelector: '#loaded-state',
          errorSelector: '#error-state',
          allowSyntheticWrite: true,
          permissionReviewed: true,
        },
      ],
      recordEvidence: (ev) => store.put(ev),
    });

    expect(res.outcome).toBe('passed');
    expect(res.scenarioOutcomes.find((s) => s.scenarioId === 'delay')?.outcome).toBe('passed');
    expect(res.scenarioOutcomes.find((s) => s.scenarioId === 'err-500')?.outcome).toBe('passed');
    expect(res.scenarioOutcomes.find((s) => s.scenarioId === 'offline')?.outcome).toBe('passed');
    expect(res.scenarioOutcomes.find((s) => s.scenarioId === 'retry')?.outcome).toBe('passed');
    expect(res.scenarioOutcomes.find((s) => s.scenarioId === 'dup-blocked')?.outcome).toBe('not-tested');
    expect(res.scenarioOutcomes.find((s) => s.scenarioId === 'dup-permitted')?.outcome).toBe('passed');
    expect(res.results.map((r) => r.ruleId)).toEqual([
      RULE_RELIABILITY_DELAY,
      RULE_RELIABILITY_SERVER_500,
      RULE_RELIABILITY_OFFLINE_ABORT,
      RULE_RELIABILITY_RETRY_RECOVERY,
      RULE_RELIABILITY_DUPLICATE_PREVENTION,
      RULE_RELIABILITY_DUPLICATE_PREVENTION,
    ]);
  }, 45_000);

  it('produces explicit failed outcome and evidence-backed finding when network test assertion fails', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const dir = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-rel-fail', runRoot: dir });
    const scope = makeScope(fixture.origin, 'fixture');

    const res = await runReliabilityAudit({
      runId: 'run-rel-fail',
      targetUrl: `${fixture.origin}/resilience`,
      scope,
      scenarios: [
        {
          id: 'missing-expected',
          kind: 'delayed-response',
          endpointPath: '/api/fixture-items',
          delayMs: 80,
          loadingSelector: '#loading-state',
          successSelector: '#loaded-state',
          errorSelector: '#error-state',
          expectedSuccessText: 'NON_EXISTENT_ITEM',
        },
      ],
      recordEvidence: (ev) => store.put(ev),
    });

    expect(res.outcome).toBe('failed');
    expect(res.results[0]?.outcome).toBe('failed');
    expect(res.coverage[0]?.outcome).toBe('failed');
    expect(res.findings).toHaveLength(1);
    expect(res.findings[0]?.evidenceIds.length).toBeGreaterThanOrEqual(2);
  }, 20_000);

  it('refuses network fault simulation outside fixture mode', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const dir = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-rel-staging', runRoot: dir });
    const scope = makeScope(fixture.origin, 'staging');

    const res = await runReliabilityAudit({
      runId: 'run-rel-staging',
      targetUrl: `${fixture.origin}/resilience`,
      scope,
      scenarios: [
        {
          id: 'delay',
          kind: 'delayed-response',
          endpointPath: '/api/fixture-items',
          loadingSelector: '#loading-state',
          successSelector: '#loaded-state',
          errorSelector: '#error-state',
        },
      ],
      recordEvidence: (ev) => store.put(ev),
    });

    expect(res.outcome).toBe('not-tested');
    expect(res.results[0]?.outcome).toBe('not-tested');
  });
});
