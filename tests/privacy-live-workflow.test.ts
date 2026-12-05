import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import { runAudit, selectAllowedAuditors } from '../packages/core/dist/index.js';
import { startFixtureServer } from '../fixtures/web/server.mjs';

describe('privacy consent through the core runner', () => {
  it('uses separate browser states and saves sanitized three-phase evidence', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    const artifactsRoot = await mkdtemp(path.join(os.tmpdir(), 'owerva-privacy-run-'));
    try {
      const analyticsEndpoint = `${fixture.origin}/api/synthetic-analytics`;
      const base = {
        version: 1, profile: 'fixture',
        target: { baseUrl: `${fixture.origin}/privacy-consent` },
        scope: { mode: 'fixture', allowedOrigins: [fixture.origin], maxPages: 1, maxDepth: 0, maxRequests: 100, maxDurationMs: 60000, maxBytes: 5000000 },
        browsers: ['chromium'], viewports: [{ width: 800, height: 600 }],
        auditors: ['privacy'], evidence: { screenshots: 'never' },
      };
      const privacyConsent = {
        policy: {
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
      };
      const config = loadConfigFromString(JSON.stringify({ ...base, privacyConsent }), { format: 'json' });
      const output = await runAudit({
        resolvedConfig: config,
        auditors: selectAllowedAuditors(config.config.auditors),
        artifactsRoot,
      });
      const rules = output.result.results.filter((result) => result.ruleId.startsWith('OWERVA-PRIV-'));
      expect(rules).toHaveLength(3);
      expect(rules.every((result) => result.outcome === 'passed')).toBe(true);
      const evidence = output.result.artifacts.find((item) => item.relativeKey.includes('privacy-consent-observations'))!;
      const saved = await readFile(path.join(output.artifactDir, evidence.relativeKey), 'utf8');
      expect(saved).toContain('post-reject');
      expect(saved).toContain('post-accept');
      expect(saved).not.toContain('abc123');

      const broken = loadConfigFromString(JSON.stringify({
        ...base,
        target: { baseUrl: `${fixture.origin}/privacy-consent-bad` },
        privacyConsent,
      }), { format: 'json' });
      const brokenOutput = await runAudit({
        resolvedConfig: broken,
        auditors: selectAllowedAuditors(broken.config.auditors),
        artifactsRoot,
      });
      expect(brokenOutput.result.results.find((result) => result.ruleId === 'OWERVA-PRIV-PRE-CONSENT-TRACKING')?.outcome).toBe('failed');
      expect(brokenOutput.result.findings.some((finding) => finding.ruleId === 'OWERVA-PRIV-PRE-CONSENT-TRACKING')).toBe(true);

      const withoutCookiePolicy = loadConfigFromString(JSON.stringify({
        ...base,
        privacyConsent: {
          ...privacyConsent,
          policy: { ...privacyConsent.policy, requiredCookieAttributes: undefined },
        },
      }), { format: 'json' });
      const partialOutput = await runAudit({
        resolvedConfig: withoutCookiePolicy,
        auditors: selectAllowedAuditors(withoutCookiePolicy.config.auditors),
        artifactsRoot,
      });
      expect(partialOutput.result.results.find((result) => result.ruleId === 'OWERVA-PRIV-COOKIE-ATTRIBUTES')?.outcome).toBe('not-tested');

      const missing = loadConfigFromString(JSON.stringify(base), { format: 'json' });
      const missingOutput = await runAudit({
        resolvedConfig: missing,
        auditors: selectAllowedAuditors(missing.config.auditors),
        artifactsRoot,
      });
      expect(missingOutput.result.results.filter((result) => result.ruleId.startsWith('OWERVA-PRIV-')).every((result) => result.outcome === 'not-tested')).toBe(true);
    } finally {
      await fixture.close();
      await rm(artifactsRoot, { recursive: true, force: true });
    }
  }, 70_000);
});
