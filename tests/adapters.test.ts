import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { normalizeAxeResults } from '../packages/adapters/axe/dist/index.js';
import {
  computeMedianAndSpread,
  normalizeLighthouseLhr,
  runLighthouseAudit,
} from '../packages/adapters/lighthouse/dist/index.js';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import {
  EXIT_CODES,
  createNavigationAuditor,
  runAudit,
  type Auditor,
} from '../packages/core/dist/index.js';
import { readEvidence } from '../packages/evidence/dist/index.js';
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

async function makeTempArtifactsDir() {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'owerva-adapters-'));
  tempDirs.push(dir);
  return dir;
}

describe('lighthouse and axe-core adapters', () => {
  it('routes Lighthouse Chrome requests through the supplied broker transport', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const config = loadConfigFromString(JSON.stringify({
      version: 1,
      profile: 'fixture',
      target: { baseUrl: `${fixture.origin}/good` },
      scope: {
        mode: 'fixture', allowedOrigins: [fixture.origin],
        maxRequests: 100, maxBytes: 10_000_000, maxDurationMs: 120_000,
      },
      auditors: ['performance'],
    }), { format: 'json' });
    const budget = new BudgetTracker(config.config.scope);
    const policy = createScopePolicy(config.config);
    let brokerRequests = 0;
    const result = await runLighthouseAudit({
      runId: 'run-lighthouse-broker',
      targetUrl: `${fixture.origin}/good`,
      environment: { browser: 'chromium', viewport: { width: 375, height: 812 } },
      policy,
      budget,
      brokerFetch: async (request) => {
        brokerRequests += 1;
        const response = await fetch(request.url, {
          method: request.method,
          headers: request.headers,
          signal: request.signal,
          redirect: 'manual',
        });
        return {
          status: response.status,
          headers: Object.fromEntries(response.headers),
          body: Buffer.from(await response.arrayBuffer()),
        };
      },
      recordEvidence: async () => ({ id: 'ev-lighthouse-broker' }),
    });
    expect(result.outcome).toBe('completed');
    if (result.outcome === 'completed') {
      expect(result.normalized.results.find((entry) => entry.ruleId === 'OWERVA-PERF-TTFB')?.outcome).toBe('not-tested');
      expect(result.normalized.provenance.measurementNote).toContain('Broker-routed');
    }
    expect(brokerRequests).toBeGreaterThan(0);
    expect(budget.snapshot().requests).toBeGreaterThan(0);
  }, 90_000);

  it('normalizes synthetic axe-core output, distinguishes manual-review/not-tested, and rejects malformed payloads', () => {
    const env = { browser: 'chromium' as const, viewport: { width: 375, height: 812 } };

    const normalized = normalizeAxeResults({
      runId: 'run-axe-1',
      targetId: 'http://127.0.0.1:4173/missing-label',
      url: 'http://127.0.0.1:4173/missing-label',
      environment: env,
      evidenceIds: ['ev-1'],
      raw: {
        testEngine: { name: 'axe-core', version: '4.14.0' },
        violations: [
          {
            id: 'label',
            impact: 'critical',
            description: 'Form elements must have labels',
            help: 'Form elements must have labels',
            helpUrl: 'https://dequeuniversity.com/rules/axe/4.14/label',
            nodes: [
              {
                target: ['input[type="text"]'],
                failureSummary: 'Fix any of the following: Form element does not have an implicit label',
              },
            ],
          },
        ],
        incomplete: [
          {
            id: 'color-contrast',
            impact: 'serious',
            description: 'Contrast cannot be determined over background image',
            help: 'Elements must meet minimum color contrast ratio thresholds',
            helpUrl: 'https://dequeuniversity.com/rules/axe/4.14/color-contrast',
            nodes: [{ target: ['.hero-text'] }],
          },
        ],
        inapplicable: [{ id: 'video-caption', nodes: [] }],
        passes: [{ id: 'html-has-lang', nodes: [] }],
      },
    });

    expect(normalized.axeVersion).toBe('4.14.0');
    expect(normalized.summaryNote.toLowerCase()).not.toContain('wcag compliant');

    expect(
      normalized.results.find((r) => r.ruleId === 'OWERVA-A11Y-LABEL')?.outcome,
    ).toBe('failed');
    expect(
      normalized.results.find((r) => r.ruleId === 'OWERVA-A11Y-COLOR-CONTRAST')?.outcome,
    ).toBe('manual-review');
    expect(
      normalized.coverage.find((c) => c.ruleId === 'OWERVA-A11Y-VIDEO-CAPTION'),
    ).toMatchObject({ outcome: 'not-tested', planned: false });
    expect(
      normalized.results.find((r) => r.ruleId === 'OWERVA-A11Y-HTML-HAS-LANG')?.outcome,
    ).toBe('passed');

    // Malformed payload rejected
    expect(() =>
      normalizeAxeResults({
        runId: 'run-axe-bad',
        targetId: 't',
        url: 'http://127.0.0.1:4173/good',
        environment: env,
        evidenceIds: ['ev-1'],
        raw: { invalid: true },
      }),
    ).toThrow();
  });

  it('normalizes synthetic Lighthouse LHR, guards missing metrics, computes median/spread, and rejects malformed payloads', () => {
    const env = { browser: 'chromium' as const, viewport: { width: 375, height: 812 } };

    const normalized = normalizeLighthouseLhr({
      runId: 'run-lh-1',
      targetId: 'http://127.0.0.1:4173/good',
      url: 'http://127.0.0.1:4173/good',
      environment: env,
      evidenceIds: ['ev-lh-1'],
      rawLhr: {
        lighthouseVersion: '13.6.0',
        userAgent: 'Mozilla/5.0 Chrome/159.0.0.0',
        configSettings: {
          formFactor: 'mobile',
          throttlingMethod: 'simulate',
          disableStorageReset: false,
        },
        categories: {
          performance: { id: 'performance', score: 0.92 },
        },
        audits: {
          'largest-contentful-paint': {
            id: 'largest-contentful-paint',
            numericValue: 1200,
            numericUnit: 'millisecond',
            score: 0.95,
          },
          'cumulative-layout-shift': {
            id: 'cumulative-layout-shift',
            numericValue: 0.02,
            numericUnit: 'unitless',
            score: 1,
          },
          'first-contentful-paint': {
            id: 'first-contentful-paint',
            scoreDisplayMode: 'notApplicable',
          },
          'total-blocking-time': {
            id: 'total-blocking-time',
            numericValue: 350,
            numericUnit: 'millisecond',
            score: 0.65,
          },
          'server-response-time': {
            id: 'server-response-time',
            scoreDisplayMode: 'metricSavings',
            numericValue: 0,
          },
        },
      },
    });

    expect(normalized.provenance.lighthouseVersion).toBe('13.6.0');
    expect(normalized.provenance.measurementNote).toContain('not converted to field INP');
    expect(normalized.metrics['largest-contentful-paint']?.valueMsOrUnit).toBe(1200);
    expect(normalized.results.find((r) => r.ruleId === 'OWERVA-PERF-TBT')?.outcome).toBe('failed');
    expect(normalized.results.find((r) => r.ruleId === 'OWERVA-PERF-FCP')?.outcome).toBe('not-tested');
    expect(normalized.results.find((r) => r.ruleId === 'OWERVA-PERF-TTFB')?.outcome).toBe('not-tested');

    expect(computeMedianAndSpread([300, 100, 200])).toEqual({
      median: 200,
      min: 100,
      max: 300,
      spread: 200,
    });

    // Malformed LHR rejected
    expect(() =>
      normalizeLighthouseLhr({
        runId: 'run-lh-bad',
        targetId: 't',
        url: 'http://127.0.0.1:4173/good',
        environment: env,
        evidenceIds: ['ev-1'],
        rawLhr: { audits: 'not-an-object' },
      }),
    ).toThrow();
  });

  it('scans /missing-label and /good with accessibility auditor only', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const artifactsRoot = await makeTempArtifactsDir();

    const missingLabelConfig = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'fixture',
        target: { baseUrl: `${fixture.origin}/missing-label` },
        scope: { mode: 'fixture', allowedOrigins: [fixture.origin] },
        auditors: ['accessibility'],
      }),
      { format: 'json' },
    );

    const badOut = await runAudit({
      resolvedConfig: missingLabelConfig,
      artifactsRoot,
    });

    expect(badOut.exitCode).toBe(EXIT_CODES.POLICY_FAIL);
    const labelFinding = badOut.result.findings.find(
      (f) => f.ruleId === 'OWERVA-A11Y-LABEL',
    );
    expect(labelFinding).toBeDefined();
    expect(labelFinding?.verification).toBe('verified');

    const goodConfig = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'fixture',
        target: { baseUrl: `${fixture.origin}/good` },
        scope: { mode: 'fixture', allowedOrigins: [fixture.origin] },
        auditors: ['accessibility'],
      }),
      { format: 'json' },
    );

    const goodOut = await runAudit({
      resolvedConfig: goodConfig,
      artifactsRoot,
    });

    expect(goodOut.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(goodOut.result.findings.filter((f) => f.verification !== 'manual-review')).toHaveLength(0);
  }, 25_000);

  it('scans controlled fast vs slow fixture with Lighthouse and retains raw provenance', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const artifactsRoot = await makeTempArtifactsDir();

    const fastConfig = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'fixture',
        target: { baseUrl: `${fixture.origin}/good` },
        scope: { mode: 'fixture', allowedOrigins: [fixture.origin] },
        auditors: ['performance'],
      }),
      { format: 'json' },
    );

    const fastOut = await runAudit({
      resolvedConfig: fastConfig,
      artifactsRoot,
    });

    expect(fastOut.run.state).toBe('completed');
    const lhEvidence = fastOut.result.artifacts.find(
      (a) => a.source === 'lighthouse' && a.kind === 'metrics',
    );
    expect(lhEvidence).toBeDefined();
    const readLh = await readEvidence(fastOut.artifactDir, lhEvidence!);
    expect(readLh.ok).toBe(true);
    if (readLh.ok) {
      const lhr = JSON.parse(readLh.bytes.toString('utf8'));
      expect(typeof lhr.lighthouseVersion).toBe('string');
      expect(lhr.audits['largest-contentful-paint']).toBeDefined();
    }

    const slowConfig = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'fixture',
        target: { baseUrl: `${fixture.origin}/slow?delayMs=800` },
        scope: { mode: 'fixture', allowedOrigins: [fixture.origin] },
        auditors: ['performance'],
      }),
      { format: 'json' },
    );

    const slowOut = await runAudit({
      resolvedConfig: slowConfig,
      artifactsRoot,
    });

    expect(slowOut.run.state).toBe('completed');
    const slowLhEv = slowOut.result.artifacts.find(
      (a) => a.source === 'lighthouse' && a.kind === 'metrics',
    );
    expect(slowLhEv).toBeDefined();
  }, 45_000);

  it('produces scanner-error and partial state on missing browser or Lighthouse timeout without erasing other results', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const artifactsRoot = await makeTempArtifactsDir();

    const resolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'fixture',
        target: { baseUrl: `${fixture.origin}/good` },
        scope: { mode: 'fixture', allowedOrigins: [fixture.origin] },
      }),
      { format: 'json' },
    );

    // Direct missing-browser check
    const missingRes = await runLighthouseAudit({
      runId: 'run-missing-chrome',
      targetUrl: `${fixture.origin}/good`,
      environment: { browser: 'chromium', viewport: { width: 375, height: 812 } },
      policy: createScopePolicy(resolved.config),
      budget: new BudgetTracker(resolved.config.scope),
      chromePath: 'Z:\\non-existent\\chrome.exe',
      recordEvidence: async () => ({ id: 'ev-1' }),
    });
    expect(missingRes.outcome).toBe('scanner-error');

    // Timeout check inside runAudit alongside a passing auditor -> partial/incomplete
    const failingPerfAuditor: Auditor = {
      id: 'performance',
      version: '1.0.0',
      plan: (ctx) => [
        {
          ruleId: 'OWERVA-PERF-LCP',
          ruleVersion: '1.0.0',
          targetId: ctx.targetUrl,
          environment: { browser: 'chromium', viewport: { width: 375, height: 812 } },
        },
      ],
      run: async () => {
        throw new Error('Lighthouse timed out after 50ms');
      },
    };

    const output = await runAudit({
      resolvedConfig: resolved,
      auditors: [createNavigationAuditor(), failingPerfAuditor],
      artifactsRoot,
    });

    expect(output.run.state).toBe('partial');
    expect(output.exitCode).toBe(EXIT_CODES.INFRA_OR_INCOMPLETE);
    expect(
      output.result.results.find((r) => r.ruleId === 'navigation.page-load')?.outcome,
    ).toBe('passed');
    expect(
      output.result.results.find((r) => r.ruleId === 'OWERVA-PERF-LCP')?.outcome,
    ).toBe('scanner-error');
  }, 20_000);
});
