import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { approveBaseline } from '../packages/auditors/visual/dist/index.js';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import { runAudit, selectAllowedAuditors } from '../packages/core/dist/index.js';
import { VisualBaseline } from '../packages/schema/dist/index.js';
import { startFixtureServer } from '../fixtures/web/server.mjs';

describe('visual auditor through the core runner', () => {
  it('records a pending candidate, then compares only an approved matching image', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    const artifactsRoot = await mkdtemp(path.join(os.tmpdir(), 'owerva-visual-run-'));
    try {
      const config = loadConfigFromString(JSON.stringify({
        version: 1,
        profile: 'fixture',
        target: { baseUrl: `${fixture.origin}/visual-clean` },
        scope: { mode: 'fixture', allowedOrigins: [fixture.origin], maxPages: 1, maxDepth: 0, maxRequests: 50, maxDurationMs: 60000, maxBytes: 5000000 },
        browsers: ['chromium'],
        viewports: [{ width: 800, height: 600 }],
        auditors: ['visual'],
        evidence: { screenshots: 'always' },
      }), { format: 'json' });
      const auditors = selectAllowedAuditors(['visual']);
      const first = await runAudit({ resolvedConfig: config, auditors, artifactsRoot });
      const candidate = first.result.results.find((item) => item.ruleId === 'OWERVA-VISUAL-BASELINE');
      expect(candidate?.outcome).toBe('not-tested');
      expect(candidate?.evidenceIds).toHaveLength(2);
      const evidence = candidate!.evidenceIds.map((id) => first.result.artifacts.find((item) => item.id === id)!);
      const image = await readFile(path.join(first.artifactDir, evidence.find((item) => item.mime === 'image/png')!.relativeKey));
      const pending = VisualBaseline.parse(JSON.parse(await readFile(path.join(first.artifactDir, evidence.find((item) => item.mime === 'application/json')!.relativeKey), 'utf8')));
      expect(pending.approval.status).toBe('pending');
      expect(pending.captureHash).toMatch(/^[a-f0-9]{64}$/);

      const approved = approveBaseline({ baseline: pending, actor: 'fixture-reviewer', reason: 'Known clean fixture' });
      const second = await runAudit({ resolvedConfig: config, auditors, artifactsRoot, visualBaseline: { metadata: approved, image } });
      expect(second.result.results.find((item) => item.ruleId === 'OWERVA-VISUAL-BASELINE')?.outcome).toBe('passed');
      await expect(runAudit({ resolvedConfig: config, auditors, artifactsRoot, visualBaseline: { metadata: approved, image: Buffer.from('wrong') } })).rejects.toThrow('image hash');
    } finally {
      await fixture.close();
      await rm(artifactsRoot, { recursive: true, force: true });
    }
  }, 60_000);
});
