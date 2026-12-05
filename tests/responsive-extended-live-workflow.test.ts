import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import { runAudit, selectAllowedAuditors } from '../packages/core/dist/index.js';
import { qualifyExtendedResponsivePartialLoad } from '../packages/core/dist/extended-responsive-auditor.js';
import { startFixtureServer } from '../fixtures/web/server.mjs';

describe('expanded responsive checks through the core runner', () => {
  it('downgrades a provisional obstruction when full load was not observed', () => {
    const environment = { browser: 'chromium' as const, viewport: { width: 375, height: 812 } };
    const qualified = qualifyExtendedResponsivePartialLoad({
      results: [{ ruleId: 'OWERVA-RESP-OBSTRUCTION', ruleVersion: '1.0.0', targetId: 'https://example.test/', outcome: 'failed', evidenceIds: ['ev-1'], reason: 'Button covered' }],
      coverage: [{ ruleId: 'OWERVA-RESP-OBSTRUCTION', targetId: 'https://example.test/', environment, planned: true, outcome: 'failed' }],
      findings: [{
        observationId: 'obs-cover', ruleId: 'OWERVA-RESP-OBSTRUCTION', ruleVersion: '1.0.0',
        targetId: 'https://example.test/', location: { url: 'https://example.test/' }, environment,
        severity: 'medium', confidence: 'high', verification: 'verified', lifecycle: 'open',
        evidenceIds: ['ev-1'], expected: 'Button reachable', actual: 'Button covered', remediation: 'Move overlay',
      }],
    });
    expect(qualified.results[0]?.outcome).toBe('manual-review');
    expect(qualified.coverage[0]?.outcome).toBe('manual-review');
    expect(qualified.findings[0]?.verification).toBe('manual-review');
  });

  it('accepts a contextual carousel and detects an obstructed control with saved evidence', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    const artifactsRoot = await mkdtemp(path.join(os.tmpdir(), 'owerva-responsive-expanded-'));
    try {
      const run = async (route: string) => {
        const config = loadConfigFromString(JSON.stringify({
          version: 1, profile: 'fixture',
          target: { baseUrl: `${fixture.origin}${route}` },
          scope: { mode: 'fixture', allowedOrigins: [fixture.origin], maxPages: 1, maxDepth: 0, maxRequests: 60, maxDurationMs: 60000, maxBytes: 5000000 },
          browsers: ['chromium'], viewports: [{ width: 375, height: 812 }],
          auditors: ['responsive-extended'], evidence: { screenshots: 'on-failure' },
        }), { format: 'json' });
        return runAudit({
          resolvedConfig: config,
          auditors: selectAllowedAuditors(config.config.auditors),
          artifactsRoot,
        });
      };

      const good = await run('/carousel-good');
      const goodRules = good.result.results.filter((result) => result.ruleId.startsWith('OWERVA-RESP-'));
      expect(goodRules).toHaveLength(5);
      expect(goodRules.every((result) => result.outcome === 'passed'), JSON.stringify(goodRules)).toBe(true);
      expect(good.result.findings.filter((finding) => finding.ruleId.startsWith('OWERVA-RESP-'))).toHaveLength(0);

      const broken = await run('/resp-obstruction-bad');
      const obstruction = broken.result.results.find((result) => result.ruleId === 'OWERVA-RESP-OBSTRUCTION');
      expect(obstruction?.outcome).toBe('failed');
      expect(broken.result.findings.some((finding) => finding.ruleId === 'OWERVA-RESP-OBSTRUCTION')).toBe(true);
      for (const evidence of broken.result.artifacts.filter((artifact) => artifact.source === '@owerva/auditor-responsive')) {
        const buffer = await readFile(path.join(broken.artifactDir, evidence.relativeKey));
        expect(createHash('sha256').update(buffer).digest('hex')).toBe(evidence.sha256);
      }
    } finally {
      await fixture.close();
      await rm(artifactsRoot, { recursive: true, force: true });
    }
  }, 60_000);
});
