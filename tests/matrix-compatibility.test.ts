import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  COMPAT_RULE_CONSOLE_FAILURE,
  COMPAT_RULE_NAVIGATION_PARITY,
  COMPAT_RULE_RENDERING_ADVISORY,
  evaluateCompatibility,
} from '../packages/auditors/compatibility/dist/index.js';
import {
  buildBrowserMatrix,
  defaultBrowserLauncher,
  type BrowserLauncher,
  type PageSnapshot,
} from '../packages/browser/dist/index.js';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import {
  createAuditPlan,
  EXIT_CODES,
  runAudit,
  selectAllowedAuditors,
  type AuditorContext,
} from '../packages/core/dist/index.js';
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
  const dir = await mkdtemp(path.join(os.tmpdir(), 'owerva-matrix-'));
  tempDirs.push(dir);
  return dir;
}

describe('browser matrix, partial engine failure, and compatibility auditor', () => {
  it('records the live clock setting in a staging plan', async () => {
    const targetUrl = 'https://staging.example.com/';
    const config = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'quick',
        target: { baseUrl: targetUrl },
        scope: { mode: 'staging', allowedOrigins: ['https://staging.example.com'] },
        auditors: ['navigation'],
      }),
      { format: 'json' },
    ).config;
    const plan = await createAuditPlan({
      config,
      targetUrl,
      activeAuditors: selectAllowedAuditors(['navigation']),
      context: { config } as AuditorContext,
    });
    expect(plan.matrixPlan.toPlannedMatrix().clockSettings).toEqual({
      deterministic: false,
    });
  });

  it('generates unique planned work IDs and exact matrix cardinality', () => {
    const plan = buildBrowserMatrix({
      targets: ['http://127.0.0.1:4173/good', 'http://127.0.0.1:4173/about'],
      rules: [
        { ruleId: 'navigation.page-load', ruleVersion: '1.0.0' },
        { ruleId: 'OWERVA-VISUAL-OVERFLOW', ruleVersion: '1.0.0' },
        {
          ruleId: 'chromium.only-rule',
          ruleVersion: '1.0.0',
          applicableBrowsers: ['chromium'],
        },
      ],
    });

    // Default matrix: 3 browsers x 3 viewports = 9 env cells per target
    expect(plan.browsers).toEqual(['chromium', 'firefox', 'webkit']);
    expect(plan.viewports).toEqual([
      { width: 375, height: 812 },
      { width: 768, height: 1024 },
      { width: 1440, height: 900 },
    ]);

    // 2 targets * (2 universal rules * 9 envs + 1 chromium-only rule * 3 viewports) = 2 * 21 = 42
    expect(plan.cardinality).toBe(42);
    expect(plan.items).toHaveLength(42);

    const uniqueIds = new Set(plan.items.map((item) => item.workId));
    expect(uniqueIds.size).toBe(plan.items.length);

    const serialized = plan.toPlannedMatrix();
    expect(serialized.cardinality).toBe(42);
    expect(serialized.entries).toHaveLength(42);
    expect(serialized.locale).toBe('en-US');
    expect(serialized.timezoneId).toBe('UTC');
  });

  it('produces partial state and exact per-engine coverage when two engines succeed and one crashes', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const artifactsRoot = await makeTempArtifactsDir();

    const launchCounts: Record<string, number> = {
      chromium: 0,
      firefox: 0,
      webkit: 0,
    };

    const mixedLauncher: BrowserLauncher = {
      launch: async (options) => {
        const browser = options.browser ?? 'chromium';
        launchCounts[browser] = (launchCounts[browser] ?? 0) + 1;
        if (browser === 'firefox') {
          throw new Error('Simulated Firefox process crash (SIGABRT)');
        }
        return defaultBrowserLauncher.launch(options);
      },
    };

    const resolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'fixture',
        target: { baseUrl: `${fixture.origin}/good` },
        scope: {
          mode: 'fixture',
          allowedOrigins: [fixture.origin],
        },
        browsers: ['chromium', 'firefox', 'webkit'],
        viewports: [{ width: 375, height: 812 }],
        auditors: ['navigation', 'compatibility'],
      }),
      { format: 'json' },
    );

    const output = await runAudit({
      resolvedConfig: resolved,
      artifactsRoot,
      browserLauncher: mixedLauncher,
    });

    expect(output.run.state).toBe('partial');
    expect(output.exitCode).toBe(EXIT_CODES.INFRA_OR_INCOMPLETE);

    // No cross-engine retries: each engine launched once
    expect(launchCounts['chromium']).toBe(1);
    expect(launchCounts['firefox']).toBe(1);
    expect(launchCounts['webkit']).toBe(1);

    // Explicit matrix persisted in manifest.json before execution
    expect(output.run.plannedMatrix).toBeDefined();
    expect(output.run.plannedMatrix!.browsers).toEqual([
      'chromium',
      'firefox',
      'webkit',
    ]);
    expect(output.run.plannedMatrix!.cardinality).toBe(
      output.run.plannedMatrix!.entries.length,
    );

    const navCoverage = output.result.coverage.filter(
      (c) => c.ruleId === 'navigation.page-load',
    );
    expect(navCoverage).toHaveLength(3);
    expect(
      navCoverage.find((c) => c.environment.browser === 'chromium')?.outcome,
    ).toBe('passed');
    expect(
      navCoverage.find((c) => c.environment.browser === 'webkit')?.outcome,
    ).toBe('passed');
    const firefoxCov = navCoverage.find(
      (c) => c.environment.browser === 'firefox',
    );
    expect(firefoxCov?.outcome).toBe('scanner-error');
    expect(firefoxCov?.reason).toContain('Simulated Firefox process crash');
  }, 45_000);

  it('runs all supported engines (Chromium, Firefox, WebKit) across viewports on /good under fixture budget', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const artifactsRoot = await makeTempArtifactsDir();

    const resolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'fixture',
        target: { baseUrl: `${fixture.origin}/good` },
        scope: {
          mode: 'fixture',
          allowedOrigins: [fixture.origin],
        },
        browsers: ['chromium', 'firefox', 'webkit'],
        viewports: [
          { width: 375, height: 812 },
          { width: 768, height: 1024 },
          { width: 1440, height: 900 },
        ],
        auditors: ['navigation', 'compatibility'],
      }),
      { format: 'json' },
    );

    const output = await runAudit({
      resolvedConfig: resolved,
      artifactsRoot,
    });

    expect(output.run.state).toBe('completed');
    expect(output.exitCode).toBe(EXIT_CODES.SUCCESS);

    const navCoverage = output.result.coverage.filter(
      (c) => c.ruleId === 'navigation.page-load',
    );
    expect(navCoverage).toHaveLength(9);
    for (const entry of navCoverage) {
      expect(entry.outcome).toBe('passed');
    }

    // Verify environment metadata recorded in navigation evidence
    const navArtifacts = output.result.artifacts.filter(
      (a) => a.source === 'navigation' && a.kind === 'network-log',
    );
    expect(navArtifacts).toHaveLength(9);
    const sampleMeta = JSON.parse(
      await readFile(
        path.join(output.artifactDir, navArtifacts[0]!.relativeKey),
        'utf8',
      ),
    );
    expect(sampleMeta.environmentMetadata).toBeDefined();
    expect(sampleMeta.environmentMetadata.engineVersion).toBeTruthy();
    expect(sampleMeta.environmentMetadata.os.platform).toBe(process.platform);
    expect(sampleMeta.environmentMetadata.locale).toBe('en-US');
    expect(sampleMeta.environmentMetadata.timezone).toBe('UTC');
    expect(sampleMeta.environmentMetadata.networkConditions.mode).toBe(
      'unthrottled',
    );
    expect(sampleMeta.environmentMetadata.clockSettings.deterministic).toBe(true);

    // Check WebKit disclaimer does not claim real Safari
    const compatSummary = output.result.artifacts.find(
      (a) => a.source === 'compatibility-auditor',
    );
    expect(compatSummary).toBeDefined();
    const compatJson = JSON.parse(
      await readFile(
        path.join(output.artifactDir, compatSummary!.relativeKey),
        'utf8',
      ),
    );
    expect(compatJson.coverageDisclaimers.webkit).toContain('not macOS/iOS Safari');
    expect(compatJson.coverageDisclaimers.deviceCoverage).toContain(
      'not physical device hardware',
    );
    expect(compatJson.baselineDataVersion).toBeNull();
  }, 60_000);

  it('marks remaining planned entries not-tested when budget expires mid-matrix', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const artifactsRoot = await makeTempArtifactsDir();

    const resolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'fixture',
        target: { baseUrl: `${fixture.origin}/good` },
        scope: {
          mode: 'fixture',
          allowedOrigins: [fixture.origin],
          maxPages: 1,
          maxRequests: 2,
        },
        browsers: ['chromium', 'firefox', 'webkit'],
        viewports: [{ width: 375, height: 812 }],
        auditors: ['navigation'],
      }),
      { format: 'json' },
    );

    const output = await runAudit({
      resolvedConfig: resolved,
      artifactsRoot,
    });

    const navCoverage = output.result.coverage.filter(
      (c) => c.ruleId === 'navigation.page-load',
    );
    expect(navCoverage).toHaveLength(3);
    expect(
      navCoverage.some((c) => c.outcome === 'not-tested'),
    ).toBe(true);
  }, 30_000);

  it('separates browser-engine differences from verified defects in compatibility evaluator', async () => {
    const baseSnapshot = (
      status: number,
      scrollWidth: number,
      consoleErrorCount = 0,
    ): PageSnapshot => ({
      requestedUrl: 'http://127.0.0.1:4173/good',
      finalUrl: 'http://127.0.0.1:4173/good',
      status,
      title: 'Fixture',
      viewport: {
        width: 375,
        height: 812,
        clientWidth: 375,
        scrollWidth,
        scrollHeight: 900,
      },
      overflowCandidates: [],
      documentHeaders: {},
      anchors: [],
      pageErrors: [],
      consoleMessages: Array.from({ length: consoleErrorCount }, () => ({
        type: 'error',
        text: 'Engine error',
      })),
      requests: [],
      responses: [],
    });

    const out = await evaluateCompatibility({
      runId: 'run-compat-test',
      targetId: 'http://127.0.0.1:4173/good',
      baselineDataVersion: '2026-01',
      observations: [
        {
          targetId: 'http://127.0.0.1:4173/good',
          finalUrl: 'http://127.0.0.1:4173/good',
          environment: {
            browser: 'chromium',
            viewport: { width: 375, height: 812 },
          },
          snapshot: baseSnapshot(200, 375, 0),
          evidenceIds: ['ev-1'],
        },
        {
          targetId: 'http://127.0.0.1:4173/good',
          finalUrl: 'http://127.0.0.1:4173/good',
          environment: {
            browser: 'webkit',
            viewport: { width: 375, height: 812 },
          },
          snapshot: {
            ...baseSnapshot(500, 420, 1),
            pageErrors: ['first runtime issue', 'second runtime issue'],
          },
          evidenceIds: ['ev-2'],
        },
      ],
      recordEvidence: async (input) => ({
        id: 'ev-compat-summary',
        kind: input.kind,
        mime: input.mime,
        sha256: 'a'.repeat(64),
        bytes: Buffer.byteLength(input.content),
        relativeKey: 'evidence/compat-summary.json',
        createdAt: new Date().toISOString(),
        source: input.source,
        sourceVersion: input.sourceVersion,
      }),
    });

    const navParity = out.results.find(
      (r) => r.ruleId === COMPAT_RULE_NAVIGATION_PARITY,
    );
    const consoleRes = out.results.find(
      (r) => r.ruleId === COMPAT_RULE_CONSOLE_FAILURE,
    );
    const renderAdv = out.results.find(
      (r) => r.ruleId === COMPAT_RULE_RENDERING_ADVISORY,
    );

    expect(navParity?.outcome).toBe('manual-review');
    expect(consoleRes?.outcome).toBe('manual-review');
    expect(consoleRes?.reason).toContain('2 uncaught page error(s), 1 console error(s)');
    expect(renderAdv?.outcome).toBe('manual-review');
    expect(
      out.findings.every((f) => f.verification === 'manual-review'),
    ).toBe(true);
  });

  it('marks scan-policy resource aborts as incomplete coverage while retaining real page errors', async () => {
    const targetId = 'https://staging.example.com/admin';
    const snapshot: PageSnapshot = {
      requestedUrl: targetId, finalUrl: targetId, status: 200,
      title: 'Admin login',
      viewport: { width: 375, height: 812, clientWidth: 375,
        scrollWidth: 375, scrollHeight: 812 },
      overflowCandidates: [], documentHeaders: {}, anchors: [], pageErrors: [],
      consoleMessages: [{ type: 'error',
        text: 'Failed to load resource: net::ERR_BLOCKED_BY_CLIENT.Inspector',
        source: 'scan-policy' }],
      requests: [{ url: 'https://outside.example.test/image.png', method: 'GET',
        resourceType: 'image', isNavigation: false, blockedReason: 'Origin outside scope' }],
      responses: [], loadEventObserved: true,
    };
    const recordEvidence = async (input: { kind: 'metrics' | 'network-log';
      mime: string; content: Buffer | string; source: string; sourceVersion: string }) => ({
      id: 'ev-scan-policy', kind: input.kind, mime: input.mime,
      sha256: 'a'.repeat(64), bytes: Buffer.byteLength(input.content),
      relativeKey: 'evidence/scan-policy.json', createdAt: new Date().toISOString(),
      source: input.source, sourceVersion: input.sourceVersion,
    });
    const observation = { targetId, finalUrl: targetId,
      environment: { browser: 'chromium' as const, viewport: { width: 375, height: 812 } },
      evidenceIds: ['ev-nav'], snapshot };
    const blockedOnly = await evaluateCompatibility({
      runId: 'scan-policy-only', targetId, observations: [observation], recordEvidence,
    });
    expect(blockedOnly.results.find((result) =>
      result.ruleId === COMPAT_RULE_CONSOLE_FAILURE)?.outcome).toBe('not-tested');
    expect(blockedOnly.findings.find((finding) =>
      finding.ruleId === COMPAT_RULE_CONSOLE_FAILURE)).toBeUndefined();

    const withRealError = await evaluateCompatibility({
      runId: 'scan-policy-and-page-error', targetId,
      observations: [{ ...observation, snapshot: {
        ...snapshot, pageErrors: ['real application exception'],
      } }], recordEvidence,
    });
    expect(withRealError.results.find((result) =>
      result.ruleId === COMPAT_RULE_CONSOLE_FAILURE)?.outcome).toBe('failed');
    expect(withRealError.findings.find((finding) =>
      finding.ruleId === COMPAT_RULE_CONSOLE_FAILURE)).toBeDefined();
  });
});
