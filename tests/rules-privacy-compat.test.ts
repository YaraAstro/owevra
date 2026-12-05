import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  COMPAT_RULE_WEB_FEATURES,
  WEB_FEATURES_DATASET_VERSION,
  evaluateCompatibility,
  evaluateWebFeaturesAdvisory,
} from '../packages/auditors/compatibility/dist/index.js';
import {
  RULE_DISC_CANONICAL,
  RULE_DISC_HEADINGS,
  RULE_DISC_METADATA,
  RULE_DISC_ROBOTS,
  RULE_DISC_SITEMAP,
  RULE_DISC_STRUCTURED_DATA,
  collectDiscoverabilitySignals,
  evaluateExtendedDiscoverability,
} from '../packages/auditors/discoverability/dist/index.js';
import { executeJourney } from '../packages/auditors/experience/dist/index.js';
import {
  PRIVACY_LEGAL_DISCLAIMER,
  RULE_PRIVACY_COOKIE_ATTRIBUTES,
  RULE_PRIVACY_DESTINATION_POLICY,
  RULE_PRIVACY_PRE_CONSENT_TRACKING,
  runPrivacyAudit,
} from '../packages/auditors/privacy/dist/index.js';
import {
  RULE_RESPONSIVE_CLIPPING,
  RULE_RESPONSIVE_LAYOUT_SHIFT,
  RULE_RESPONSIVE_OBSTRUCTION,
  RULE_RESPONSIVE_OVERLAP,
  RULE_RESPONSIVE_TEXT_OVERFLOW,
  collectResponsiveGeometry,
  evaluateExtendedResponsiveRules,
  evaluateHorizontalOverflow,
} from '../packages/auditors/responsive/dist/index.js';
import {
  HEADLESS_EMULATION_NOTE,
  openApprovedPage,
  runApprovedBrowserSession,
} from '../packages/browser/dist/index.js';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import { EvidenceStore } from '../packages/evidence/dist/index.js';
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
  const dir = await mkdtemp(path.join(os.tmpdir(), 'owerva-t23-'));
  tempDirs.push(dir);
  return dir;
}

function makeScope(origin: string) {
  const resolved = loadConfigFromString(
    JSON.stringify({
      version: 1,
      profile: 'fixture',
      target: { baseUrl: `${origin}/good` },
      scope: {
        mode: 'fixture',
        allowedOrigins: [origin],
      },
    }),
    { format: 'json' },
  );
  return {
    policy: createScopePolicy(resolved.config)!,
    budget: new BudgetTracker(resolved.config.scope),
  };
}

describe('T23 Step 1: extended responsive rules with two fixture variants each', () => {
  const cases = [
    {
      name: 'clipping',
      ruleId: RULE_RESPONSIVE_CLIPPING,
      badPath: '/resp-clipping-bad',
      goodPath: '/resp-clipping-good',
    },
    {
      name: 'text overflow',
      ruleId: RULE_RESPONSIVE_TEXT_OVERFLOW,
      badPath: '/resp-text-overflow-bad',
      goodPath: '/resp-text-overflow-good',
    },
    {
      name: 'overlap',
      ruleId: RULE_RESPONSIVE_OVERLAP,
      badPath: '/resp-overlap-bad',
      goodPath: '/resp-overlap-good',
    },
    {
      name: 'obstruction / hit testing',
      ruleId: RULE_RESPONSIVE_OBSTRUCTION,
      badPath: '/resp-obstruction-bad',
      goodPath: '/resp-obstruction-good',
    },
    {
      name: 'layout shift',
      ruleId: RULE_RESPONSIVE_LAYOUT_SHIFT,
      badPath: '/resp-cls-bad',
      goodPath: '/resp-cls-good',
    },
  ] as const;

  for (const tc of cases) {
    it(`evaluates ${tc.name} across bad and good fixture variants`, async () => {
      const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
      cleanups.push(fixture.close);
      const dir = await makeTempDir();
      const store = new EvidenceStore({ runId: `run-resp-${tc.name}`, runRoot: dir });
      const scope = makeScope(fixture.origin);
      const env = {
        browser: 'chromium' as const,
        viewport: { width: 375, height: 812 },
      };

      const runVariant = async (routePath: string) => {
        const session = await runApprovedBrowserSession(
          {
            browser: env.browser,
            viewport: env.viewport,
            run: async (page) => {
              await page.goto(`${fixture.origin}${routePath}`, {
                waitUntil: 'load',
              });
              const geometry = await collectResponsiveGeometry(page, {
                settleMs: 120,
                ...(routePath === '/resp-cls-bad'
                  ? {
                      afterBaseline: () => page.evaluate(() => {
                        (window as unknown as { owervaTriggerLayoutShift: () => void }).owervaTriggerLayoutShift();
                      }),
                    }
                  : {}),
              });
              const shot = await page.screenshot({ animations: 'disabled' });
              return { geometry, shot };
            },
          },
          scope,
        );
        expect(session.outcome).toBe('completed');
        if (session.outcome !== 'completed') {
          throw new Error('Expected completed session');
        }
        return evaluateExtendedResponsiveRules({
          runId: 'run-resp',
          targetId: `${fixture.origin}${routePath}`,
          environment: env,
          geometry: session.value.geometry,
          screenshotMode: 'on-failure',
          captureScreenshot: async () => session.value.shot,
          recordEvidence: (ev) => store.put(ev),
        });
      };

      const badOut = await runVariant(tc.badPath);
      expect(
        badOut.results.find((r) => r.ruleId === tc.ruleId)?.outcome,
      ).toBe('failed');
      expect(
        badOut.findings.some((f) => f.ruleId === tc.ruleId),
      ).toBe(true);

      const goodOut = await runVariant(tc.goodPath);
      expect(
        goodOut.results.find((r) => r.ruleId === tc.ruleId)?.outcome,
      ).toBe('passed');
      expect(
        goodOut.findings.some((f) => f.ruleId === tc.ruleId),
      ).toBe(false);
    }, 30_000);
  }

  it('treats known-good carousel scroll container contextually without false overflow failure', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const dir = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-carousel', runRoot: dir });
    const scope = makeScope(fixture.origin);

    const pageRes = await openApprovedPage(
      {
        url: `${fixture.origin}/carousel-good`,
        viewport: { width: 375, height: 812 },
      },
      scope,
    );
    expect(pageRes.outcome).toBe('completed');
    if (pageRes.outcome !== 'completed') return;

    const evalOut = await evaluateHorizontalOverflow({
      runId: 'run-carousel',
      targetId: `${fixture.origin}/carousel-good`,
      environment: { browser: 'chromium', viewport: { width: 375, height: 812 } },
      snapshot: pageRes.snapshot,
      screenshotMode: 'on-failure',
      recordEvidence: (ev) => store.put(ev),
    });
    expect(evalOut.result.outcome).toBe('passed');
  }, 15_000);
});

describe('T23 Step 2: extended discoverability rules', () => {
  it('validates canonical, robots, sitemap, headings, metadata, and local JSON-LD syntax', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const dir = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-disc', runRoot: dir });
    const scope = makeScope(fixture.origin);
    const env = {
      browser: 'chromium' as const,
      viewport: { width: 1280, height: 720 },
    };

    const [robotsRes, sitemapRes] = await Promise.all([
      fetch(`${fixture.origin}/robots.txt`),
      fetch(`${fixture.origin}/sitemap.xml`),
    ]);
    const robotsTxtBody = await robotsRes.text();
    const sitemapXmlBody = await sitemapRes.text();

    const goodSession = await runApprovedBrowserSession(
      {
        browser: env.browser,
        viewport: env.viewport,
        run: async (page) => {
          await page.goto(`${fixture.origin}/disc-good`, { waitUntil: 'load' });
          return collectDiscoverabilitySignals(page, `${fixture.origin}/disc-good`);
        },
      },
      scope,
    );
    expect(goodSession.outcome).toBe('completed');
    if (goodSession.outcome !== 'completed') return;

    const ev = await store.put({
      kind: 'metrics',
      mime: 'application/json',
      content: JSON.stringify(goodSession.value),
      source: 'test',
      sourceVersion: '1.0.0',
    });

    const goodOut = evaluateExtendedDiscoverability({
      runId: 'run-disc-good',
      targetId: `${fixture.origin}/disc-good`,
      environment: env,
      signals: goodSession.value,
      robotsTxtBody,
      sitemapXmlBody,
      observedUrls: [`${fixture.origin}/disc-good`],
      evidenceIds: [ev.id],
    });
    expect(goodOut.results.every((r) => r.outcome === 'passed')).toBe(true);
    expect(goodOut.findings).toHaveLength(0);
    const graphOut = evaluateExtendedDiscoverability({
      runId: 'run-disc-graph',
      targetId: `${fixture.origin}/disc-good`,
      environment: env,
      signals: {
        ...goodSession.value,
        jsonLdScripts: ['{"@context":"https://schema.org","@graph":[{"@type":"WebSite"}]}'],
      },
      robotsTxtBody,
      sitemapXmlBody,
      evidenceIds: [ev.id],
    });
    expect(graphOut.results.find((result) => result.ruleId === RULE_DISC_STRUCTURED_DATA)?.outcome).toBe('passed');

    // Bad variant: missing canonical, skipped heading, missing metadata, invalid JSON-LD
    const badSession = await runApprovedBrowserSession(
      {
        browser: env.browser,
        viewport: env.viewport,
        run: async (page) => {
          await page.goto(`${fixture.origin}/disc-bad`, { waitUntil: 'load' });
          return collectDiscoverabilitySignals(page, `${fixture.origin}/disc-bad`);
        },
      },
      scope,
    );
    expect(badSession.outcome).toBe('completed');
    if (badSession.outcome !== 'completed') return;

    const badOut = evaluateExtendedDiscoverability({
      runId: 'run-disc-bad',
      targetId: `${fixture.origin}/disc-bad`,
      environment: env,
      signals: badSession.value,
      robotsTxtBody,
      sitemapXmlBody,
      observedUrls: [`${fixture.origin}/disc-bad`],
      evidenceIds: [ev.id],
    });
    expect(
      badOut.results.find((r) => r.ruleId === RULE_DISC_CANONICAL)?.outcome,
    ).toBe('failed');
    expect(
      badOut.results.find((r) => r.ruleId === RULE_DISC_HEADINGS)?.outcome,
    ).toBe('failed');
    expect(
      badOut.results.find((r) => r.ruleId === RULE_DISC_METADATA)?.outcome,
    ).toBe('failed');
    expect(
      badOut.results.find((r) => r.ruleId === RULE_DISC_STRUCTURED_DATA)?.outcome,
    ).toBe('failed');
    expect(
      badOut.results.find((r) => r.ruleId === RULE_DISC_SITEMAP)?.outcome,
    ).toBe('failed');
    expect(
      badOut.results.find((r) => r.ruleId === RULE_DISC_ROBOTS)?.outcome,
    ).toBe('passed');
  }, 25_000);
});

describe('T23 Step 3: privacy consent-state auditor (@owerva/auditor-privacy)', () => {
  it('compares pre/post-consent cookies and sanitized destinations without legal compliance claims', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const dir = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-priv', runRoot: dir });
    const scope = makeScope(fixture.origin);
    const analyticsEndpoint = `${fixture.origin}/api/synthetic-analytics`;

    // Clean consent journey with known policy
    const cleanOut = await runPrivacyAudit({
      runId: 'run-priv-clean',
      targetUrl: `${fixture.origin}/privacy-consent`,
      scope,
      consentPolicy: {
        allowedPreConsentOrigins: [fixture.origin],
        allowedPostAcceptOrigins: [fixture.origin, analyticsEndpoint],
        deniedAfterRejectOrigins: [analyticsEndpoint],
        requiredCookieAttributes: { sameSite: 'Lax' },
      },
      journey: {
        rejectSelector: '#reject-consent',
        acceptSelector: '#accept-consent',
        triggerActionSelector: '#trigger-analytics',
      },
      recordEvidence: (ev) => store.put(ev),
    });
    expect(cleanOut.outcome).toBe('passed');
    expect(cleanOut.disclaimer).toBe(PRIVACY_LEGAL_DISCLAIMER);
    // Secret query values stripped; only keys retained
    const acceptDests = cleanOut.phases
      .find((p) => p.phase === 'post-accept')
      ?.destinations.find((d) => d.pathname === '/api/synthetic-analytics');
    expect(acceptDests?.queryParamKeys).toEqual(['event', 'secretToken']);
    expect(JSON.stringify(cleanOut.phases)).not.toContain('abc123');

    // Unknown destination stays unknown -> manual-review
    const unknownOut = await runPrivacyAudit({
      runId: 'run-priv-unknown',
      targetUrl: `${fixture.origin}/privacy-consent`,
      scope,
      consentPolicy: {
        allowedPreConsentOrigins: [fixture.origin],
        allowedPostAcceptOrigins: [fixture.origin],
        deniedAfterRejectOrigins: [],
      },
      journey: {
        rejectSelector: '#reject-consent',
        acceptSelector: '#accept-consent',
        triggerActionSelector: '#trigger-analytics',
      },
      recordEvidence: (ev) => store.put(ev),
    });
    expect(unknownOut.outcome).toBe('manual-review');
    expect(
      unknownOut.results.find((r) => r.ruleId === RULE_PRIVACY_DESTINATION_POLICY)
        ?.outcome,
    ).toBe('manual-review');

    // Violation fixture: pre-consent tracking + missing Secure/SameSite cookie
    const badOut = await runPrivacyAudit({
      runId: 'run-priv-bad',
      targetUrl: `${fixture.origin}/privacy-consent-bad`,
      scope,
      consentPolicy: {
        allowedPreConsentOrigins: [fixture.origin],
        allowedPostAcceptOrigins: [fixture.origin, analyticsEndpoint],
        deniedAfterRejectOrigins: [analyticsEndpoint],
        requiredCookieAttributes: { secure: true, sameSite: 'Strict' },
      },
      journey: {
        rejectSelector: '#reject-consent',
        acceptSelector: '#accept-consent',
        triggerActionSelector: '#trigger-analytics',
      },
      recordEvidence: (ev) => store.put(ev),
    });
    expect(badOut.outcome).toBe('failed');
    expect(
      badOut.results.find((r) => r.ruleId === RULE_PRIVACY_PRE_CONSENT_TRACKING)
        ?.outcome,
    ).toBe('failed');
    expect(
      badOut.results.find((r) => r.ruleId === RULE_PRIVACY_COOKIE_ATTRIBUTES)
        ?.outcome,
    ).toBe('failed');
    expect(JSON.stringify(badOut.phases)).not.toContain('secret999');
  }, 30_000);
});

describe('T23 Step 4 & Verify P2: web-features advisory, modal failure, and cross-browser disclaimers', () => {
  it('evaluates explicit web-features against pinned data without attributing unrelated browser errors', async () => {
    const dir = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-wf', runRoot: dir });

    const out = await evaluateWebFeaturesAdvisory({
      runId: 'run-wf',
      targetId: 'http://127.0.0.1:4173/good',
      observedFeatures: [
        {
          featureId: 'anchor-positioning',
          source: 'css-rule',
          detail: 'anchor-name: --trigger',
        },
        {
          featureId: 'flexbox',
          source: 'css-rule',
          detail: 'display: flex',
        },
      ],
      targetPolicy: {
        browsers: ['chromium', 'firefox', 'webkit'],
        requireBaseline: true,
      },
      observations: [
        {
          targetId: 'http://127.0.0.1:4173/good',
          finalUrl: 'http://127.0.0.1:4173/good',
          environment: {
            browser: 'firefox',
            viewport: { width: 1280, height: 720 },
          },
          snapshot: {
            requestedUrl: 'http://127.0.0.1:4173/good',
            finalUrl: 'http://127.0.0.1:4173/good',
            status: 200,
            title: 'Fixture',
            viewport: {
              width: 1280,
              height: 720,
              clientWidth: 1280,
              scrollWidth: 1280,
              scrollHeight: 720,
            },
            overflowCandidates: [],
            documentHeaders: {},
            anchors: [],
            pageErrors: ['Anchor positioning layout error'],
            consoleMessages: [],
            requests: [],
            responses: [],
          },
          evidenceIds: [],
        },
      ],
      recordEvidence: (ev) => store.put(ev),
    });

    expect(out.datasetVersion).toBe(WEB_FEATURES_DATASET_VERSION);
    expect(out.advisories).toHaveLength(1);
    expect(out.advisories[0]?.featureId).toBe('anchor-positioning');
    expect(out.advisories[0]?.corroboratedByFailure).toBe(false);
    expect(out.results[0]?.ruleId).toBe(COMPAT_RULE_WEB_FEATURES);
    expect(out.results[0]?.outcome).toBe('manual-review');
    expect(out.findings[0]?.actual).toContain(WEB_FEATURES_DATASET_VERSION);

    // Also verify compatibility engine disclaimers include headless emulation note
    const compatOut = await evaluateCompatibility({
      runId: 'run-wf',
      targetId: 'http://127.0.0.1:4173/good',
      observations: [
        {
          targetId: 'http://127.0.0.1:4173/good',
          finalUrl: 'http://127.0.0.1:4173/good',
          environment: {
            browser: 'chromium',
            viewport: { width: 1280, height: 720 },
          },
          snapshot: {
            requestedUrl: 'http://127.0.0.1:4173/good',
            finalUrl: 'http://127.0.0.1:4173/good',
            status: 200,
            title: 'Fixture',
            viewport: {
              width: 1280,
              height: 720,
              clientWidth: 1280,
              scrollWidth: 1280,
              scrollHeight: 720,
            },
            overflowCandidates: [],
            documentHeaders: {},
            anchors: [],
            pageErrors: [],
            consoleMessages: [],
            requests: [],
            responses: [],
          },
          evidenceIds: [],
        },
      ],
      recordEvidence: (ev) => store.put(ev),
    });
    expect(compatOut.artifacts.length).toBeGreaterThan(0);
    expect(HEADLESS_EMULATION_NOTE).toContain('not physical device');
  });

  it('verifies deliberate modal failure with tested vs skipped steps (Verify P2)', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const dir = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-modal-fail', runRoot: dir });
    const scope = makeScope(fixture.origin);

    const out = await executeJourney({
      runId: 'run-modal-fail',
      baseUrl: fixture.origin,
      scope,
      journey: {
        version: 1,
        id: 'modal-failure-check',
        steps: [
          { id: 'nav', action: 'navigate', path: '/gallery-broken' },
          {
            id: 'open',
            action: 'click',
            locator: { role: 'button', name: 'Open gallery' },
          },
          {
            id: 'expect-open',
            action: 'assert-visible',
            locator: { role: 'dialog', name: 'Product gallery' },
          },
          { id: 'esc', action: 'press', key: 'Escape' },
          {
            id: 'expect-closed',
            action: 'assert-hidden',
            locator: { role: 'dialog', name: 'Product gallery' },
            timeoutMs: 600,
          },
          {
            id: 'dependent-step',
            action: 'assert-focus',
            locator: { role: 'button', name: 'Open gallery' },
          },
        ],
      },
      recordEvidence: (ev) => store.put(ev),
    });

    expect(out.outcome).toBe('failed');
    expect(out.steps.find((s) => s.stepId === 'expect-closed')?.outcome).toBe(
      'failed',
    );
    expect(out.steps.find((s) => s.stepId === 'dependent-step')?.outcome).toBe(
      'skipped',
    );
  }, 20_000);
});
