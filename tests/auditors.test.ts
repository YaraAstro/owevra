import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  RULE_BROKEN_LINKS,
  evaluateBrokenLinks,
  evaluateDocumentTitle,
} from '../packages/auditors/discoverability/dist/index.js';
import {
  OVERFLOW_RULE_ID,
  evaluateHorizontalOverflow,
} from '../packages/auditors/responsive/dist/index.js';
import {
  RULE_COOKIES,
  RULE_CSP,
  RULE_HTTPS_HSTS,
  RULE_MIXED_CONTENT,
  RULE_REFERRER,
  RULE_XCTO,
  evaluateSecurityHeaders,
  evaluateTransportSecurity,
} from '../packages/auditors/security/dist/index.js';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import { EXIT_CODES, runAudit } from '../packages/core/dist/index.js';
import { readEvidence } from '../packages/evidence/dist/index.js';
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
  const dir = await mkdtemp(path.join(os.tmpdir(), 'owerva-auditors-'));
  tempDirs.push(dir);
  return dir;
}

describe('native auditors: responsive, security, discoverability', () => {
  it('runs supplied routes and sitemap discovery through the navigation auditor', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const artifactsRoot = await makeTempArtifactsDir();
    const resolved = loadConfigFromString(JSON.stringify({
      version: 1,
      profile: 'quick',
      target: {
        baseUrl: `${fixture.origin}/good`,
        routes: ['/crawl-runtime-error'],
        includeSitemap: true,
      },
      scope: {
        mode: 'fixture',
        allowedOrigins: [fixture.origin],
        maxPages: 3,
        maxDepth: 1,
        maxRequests: 30,
      },
      browsers: ['chromium'],
      viewports: [{ width: 375, height: 812 }],
      auditors: ['navigation'],
    }), { format: 'json' });

    const output = await runAudit({ resolvedConfig: resolved, artifactsRoot });
    const targets = output.result.results
      .filter((result) => result.ruleId === 'navigation.page-load')
      .map((result) => result.targetId);
    expect(targets).toEqual([
      `${fixture.origin}/good`,
      `${fixture.origin}/crawl-runtime-error`,
      `${fixture.origin}/disc-good`,
    ]);
    const ledgerEv = output.result.artifacts.find((artifact) => artifact.source === 'crawler');
    const savedLedger = await readEvidence(output.artifactDir, ledgerEv!);
    expect(savedLedger.ok).toBe(true);
    if (savedLedger.ok) {
      expect(JSON.parse(savedLedger.bytes.toString('utf8')).counts.tested).toBe(3);
    }
  }, 25_000);

  it('reports a saved page error after the crawl reaches its page ceiling', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const artifactsRoot = await makeTempArtifactsDir();
    const resolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'quick',
        target: { baseUrl: `${fixture.origin}/crawl-runtime-error` },
        scope: {
          mode: 'fixture',
          allowedOrigins: [fixture.origin],
          maxPages: 1,
          maxDepth: 1,
          maxRequests: 20,
        },
        browsers: ['chromium'],
        viewports: [{ width: 375, height: 812 }],
        auditors: ['navigation', 'compatibility'],
      }),
      { format: 'json' },
    );

    const output = await runAudit({ resolvedConfig: resolved, artifactsRoot });
    const consoleResult = output.result.results.find(
      (result) => result.ruleId === 'OWERVA-COMPAT-CONSOLE-FAILURE',
    );
    expect(consoleResult?.outcome).toBe('failed');
    expect(consoleResult?.reason).toContain('1 console error(s)');
    expect(output.result.findings.some(
      (finding) => finding.ruleId === 'OWERVA-COMPAT-CONSOLE-FAILURE',
    )).toBe(true);
    const ledgerEv = output.result.artifacts.find((artifact) => artifact.source === 'crawler');
    expect(ledgerEv).toBeDefined();
    const savedLedger = await readEvidence(output.artifactDir, ledgerEv!);
    expect(savedLedger.ok).toBe(true);
    if (savedLedger.ok) {
      expect(JSON.parse(savedLedger.bytes.toString('utf8')).entries.some(
        (entry: { disposition: string; reason?: string }) =>
          entry.disposition === 'budget-skipped' &&
          entry.reason?.includes('Page budget exhausted'),
      )).toBe(true);
    }
  }, 20_000);

  it('scans /overflow at mobile and desktop, capturing screenshot & measured width on mobile and passing on desktop', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const artifactsRoot = await makeTempArtifactsDir();

    const resolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'quick',
        target: { baseUrl: `${fixture.origin}/overflow` },
        scope: {
          mode: 'fixture',
          allowedOrigins: [fixture.origin],
        },
        auditors: ['responsive'],
        evidence: { screenshots: 'on-failure' },
      }),
      { format: 'json' },
    );

    const output = await runAudit({
      resolvedConfig: resolved,
      artifactsRoot,
    });

    expect(output.exitCode).toBe(EXIT_CODES.POLICY_FAIL);

    const overflowResults = output.result.results.filter(
      (r) => r.ruleId === OVERFLOW_RULE_ID,
    );
    expect(overflowResults).toHaveLength(2);

    const mobileCoverage = output.result.coverage.find(
      (c) =>
        c.ruleId === OVERFLOW_RULE_ID && c.environment.viewport.width === 375,
    );
    const desktopCoverage = output.result.coverage.find(
      (c) =>
        c.ruleId === OVERFLOW_RULE_ID && c.environment.viewport.width === 1440,
    );
    expect(mobileCoverage?.outcome).toBe('failed');
    expect(desktopCoverage?.outcome).toBe('passed');

    const overflowFinding = output.result.findings.find(
      (f) => f.ruleId === OVERFLOW_RULE_ID,
    );
    expect(overflowFinding).toBeDefined();
    expect(overflowFinding?.verification).toBe('verified');
    expect(overflowFinding?.actual).toContain('375');

    // Verify actual screenshot artifact exists and passes SHA-256 verification
    const shotEv = output.result.artifacts.find(
      (a) => a.kind === 'screenshot' && a.source === 'responsive-auditor',
    );
    expect(shotEv).toBeDefined();
    const readShot = await readEvidence(output.artifactDir, shotEv!);
    expect(readShot.ok).toBe(true);
    if (readShot.ok) {
      expect(readShot.bytes.subarray(0, 4).toString('hex')).toBe('89504e47'); // PNG magic
    }
  }, 20_000);

  it('scans /good at mobile and desktop with zero overflow false positives', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const artifactsRoot = await makeTempArtifactsDir();

    const resolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'quick',
        target: { baseUrl: `${fixture.origin}/good` },
        scope: {
          mode: 'fixture',
          allowedOrigins: [fixture.origin],
        },
        auditors: ['responsive', 'discoverability'],
      }),
      { format: 'json' },
    );

    const output = await runAudit({
      resolvedConfig: resolved,
      artifactsRoot,
    });

    expect(output.exitCode).toBe(EXIT_CODES.SUCCESS);
    expect(output.result.findings).toHaveLength(0);
    expect(
      output.result.results
        .filter((r) => r.ruleId === OVERFLOW_RULE_ID)
        .every((r) => r.outcome === 'passed'),
    ).toBe(true);
  }, 20_000);

  it('treats intentional scroll containers/carousels as manual-review and refuses confirmed findings if evidence capture fails', async () => {
    const env = { browser: 'chromium' as const, viewport: { width: 375, height: 812 } };

    // Intentional horizontal scroll container -> manual-review
    const manualRes = await evaluateHorizontalOverflow({
      runId: 'r-manual',
      targetId: 'http://127.0.0.1:4173/carousel',
      environment: env,
      screenshotMode: 'never',
      recordEvidence: async () => {
        throw new Error('Should not be called');
      },
      snapshot: {
        requestedUrl: 'http://127.0.0.1:4173/carousel',
        finalUrl: 'http://127.0.0.1:4173/carousel',
        status: 200,
        title: 'Carousel',
        viewport: {
          width: 375,
          height: 812,
          clientWidth: 375,
          scrollWidth: 800,
          scrollHeight: 812,
        },
        overflowCandidates: [
          {
            selector: 'div.carousel',
            tagName: 'div',
            left: 0,
            right: 800,
            width: 800,
            height: 200,
            classification: 'ambiguous-intentional',
            reason: 'Inside carousel/slider container',
          },
        ],
        documentHeaders: {},
        anchors: [],
        pageErrors: [],
        consoleMessages: [],
        requests: [],
        responses: [],
      },
    });
    expect(manualRes.result.outcome).toBe('manual-review');
    expect(manualRes.findings[0]?.verification).toBe('manual-review');

    // Failure to capture evidence -> scanner-error, never verified finding
    const failedEv = await evaluateHorizontalOverflow({
      runId: 'r-ev-fail',
      targetId: 'http://127.0.0.1:4173/overflow',
      environment: env,
      screenshotMode: 'on-failure',
      recordEvidence: async () => {
        throw new Error('Disk full');
      },
      snapshot: {
        requestedUrl: 'http://127.0.0.1:4173/overflow',
        finalUrl: 'http://127.0.0.1:4173/overflow',
        status: 200,
        title: 'Overflow',
        viewport: {
          width: 375,
          height: 812,
          clientWidth: 375,
          scrollWidth: 1200,
          scrollHeight: 812,
        },
        overflowCandidates: [
          {
            selector: 'div',
            tagName: 'div',
            left: 0,
            right: 1200,
            width: 1200,
            height: 50,
            classification: 'confirmed',
            reason: 'Element extends beyond clientWidth',
          },
        ],
        documentHeaders: {},
        anchors: [],
        pageErrors: [],
        consoleMessages: [],
        requests: [],
        responses: [],
      },
    });
    expect(failedEv.result.outcome).toBe('scanner-error');
    expect(failedEv.findings).toHaveLength(0);
  });

  it('evaluates missing vs inapplicable security headers and transport rules without critical inflation', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const artifactsRoot = await makeTempArtifactsDir();

    // /headers has CSP, XCTO, Referrer-Policy configured
    const resolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'fixture',
        target: { baseUrl: `${fixture.origin}/headers` },
        scope: {
          mode: 'fixture',
          allowedOrigins: [fixture.origin],
        },
        auditors: ['security'],
      }),
      { format: 'json' },
    );

    const output = await runAudit({
      resolvedConfig: resolved,
      artifactsRoot,
    });

    const csp = output.result.results.find((r) => r.ruleId === RULE_CSP);
    const xcto = output.result.results.find((r) => r.ruleId === RULE_XCTO);
    const ref = output.result.results.find((r) => r.ruleId === RULE_REFERRER);
    const https = output.result.results.find((r) => r.ruleId === RULE_HTTPS_HSTS);
    const mixed = output.result.results.find((r) => r.ruleId === RULE_MIXED_CONTENT);
    const cookies = output.result.results.find((r) => r.ruleId === RULE_COOKIES);

    expect(csp?.outcome).toBe('passed');
    expect(xcto?.outcome).toBe('passed');
    expect(ref?.outcome).toBe('passed');
    // Plain HTTP fixture -> HTTPS, mixed-content, and absent cookies are inapplicable (not-tested)
    expect(https?.outcome).toBe('not-tested');
    expect(mixed?.outcome).toBe('not-tested');
    expect(cookies?.outcome).toBe('not-tested');

    // No missing header is ever rated critical
    for (const f of output.result.findings) {
      expect(f.severity).not.toBe('critical');
    }

    // Direct unit check: HTTPS + Set-Cookie missing Secure/HttpOnly
    const env = { browser: 'chromium' as const, viewport: { width: 375, height: 812 } };
    const httpsCookies = evaluateSecurityHeaders({
      runId: 'r-sec',
      targetId: 'https://example.com/',
      url: 'https://example.com/',
      status: 200,
      headers: {
        'content-type': 'text/html',
        'set-cookie': 'sid=[MASKED]; Path=/',
      },
      environment: env,
      evidenceIds: ['ev-1'],
    });
    expect(
      httpsCookies.results.find((r) => r.ruleId === RULE_COOKIES)?.outcome,
    ).toBe('failed');

    const httpsTransport = evaluateTransportSecurity({
      runId: 'r-sec',
      targetId: 'https://example.com/',
      url: 'https://example.com/',
      mode: 'staging',
      headers: {},
      subresourceUrls: ['http://insecure.example/app.js'],
      environment: env,
      evidenceIds: ['ev-1'],
    });
    expect(
      httpsTransport.results.find((r) => r.ruleId === RULE_HTTPS_HSTS)?.outcome,
    ).toBe('failed');
    expect(
      httpsTransport.results.find((r) => r.ruleId === RULE_MIXED_CONTENT)?.outcome,
    ).toBe('failed');
  }, 20_000);

  it('detects 404 broken links from bounded crawler observations and handles hostile text safely', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const artifactsRoot = await makeTempArtifactsDir();

    const brokenResolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'fixture',
        target: { baseUrl: `${fixture.origin}/broken-link` },
        scope: {
          mode: 'fixture',
          allowedOrigins: [fixture.origin],
          maxPages: 5,
          maxDepth: 2,
        },
        auditors: ['discoverability'],
      }),
      { format: 'json' },
    );

    const output = await runAudit({
      resolvedConfig: brokenResolved,
      artifactsRoot,
    });

    expect(output.exitCode).toBe(EXIT_CODES.POLICY_FAIL);
    const brokenFinding = output.result.findings.find(
      (f) => f.ruleId === RULE_BROKEN_LINKS,
    );
    expect(brokenFinding).toBeDefined();
    expect(brokenFinding?.actual).toContain('HTTP 404');

    // Empty title check
    const env = { browser: 'chromium' as const, viewport: { width: 375, height: 812 } };
    const titleEmpty = evaluateDocumentTitle({
      runId: 'r-title',
      targetId: 'http://127.0.0.1:4173/no-title',
      url: 'http://127.0.0.1:4173/no-title',
      title: '   ',
      environment: env,
      evidenceIds: ['ev-1'],
    });
    expect(titleEmpty.results[0]?.outcome).toBe('failed');

    // Off-scope excluded entries are never reported as broken links
    const linksOut = evaluateBrokenLinks({
      runId: 'r-links',
      targetId: 'http://127.0.0.1:4173/good',
      entries: [
        {
          url: 'https://offsite.example/broken',
          disposition: 'excluded',
        },
      ],
      environment: env,
      evidenceIds: ['ev-1'],
    });
    expect(linksOut.results[0]?.outcome).toBe('passed');

    // Hostile strings page executes cleanly
    const hostileResolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'fixture',
        target: { baseUrl: `${fixture.origin}/hostile` },
        scope: {
          mode: 'fixture',
          allowedOrigins: [fixture.origin],
        },
        auditors: ['discoverability'],
      }),
      { format: 'json' },
    );
    const hostileOut = await runAudit({
      resolvedConfig: hostileResolved,
      artifactsRoot,
    });
    expect(hostileOut.exitCode).toBe(EXIT_CODES.SUCCESS);
  }, 20_000);
});
