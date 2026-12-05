import { describe, expect, it } from 'vitest';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import {
  createNavigationAuditor,
  type AuditorContext,
} from '../packages/core/dist/index.js';
import { BudgetTracker, createScopePolicy } from '../packages/scope/dist/index.js';

describe('navigation failure evidence', () => {
  it('links a timed-out page result to bounded browser diagnostics', async () => {
    const resolved = loadConfigFromString(JSON.stringify({
      version: 1,
      profile: 'quick',
      target: { baseUrl: 'http://127.0.0.1:4173/slow' },
      scope: { mode: 'fixture', allowedOrigins: ['http://127.0.0.1:4173'] },
      browsers: ['chromium'],
      viewports: [{ width: 375, height: 812 }],
    }), { format: 'json' });
    const saved: Array<{ id: string; content: string }> = [];
    const context = {
      runId: 'run-navigation-timeout',
      config: resolved.config,
      targetUrl: resolved.config.target.baseUrl,
      policy: createScopePolicy(resolved.config),
      budget: new BudgetTracker(resolved.config.scope),
      observations: { pages: [] },
      openPage: async () => ({
        outcome: 'scanner-error',
        reason: 'page.goto: Timeout 30000ms exceeded',
        status: 200,
        pageErrors: ['runtime error'],
        consoleErrors: [{ type: 'error', text: 'console error' }],
        responseCount: 3,
        blockedRequestReasons: ['Out of approved scope'],
      }),
      recordEvidence: async (input: { content: Buffer | string }) => {
        const id = `ev-${saved.length + 1}`;
        saved.push({ id, content: String(input.content) });
        return {
          id,
          runId: 'run-navigation-timeout',
          kind: 'network-log',
          mime: 'application/json',
          sha256: 'a'.repeat(64),
          bytes: Buffer.byteLength(input.content),
          relativeKey: `${id}.json`,
          redactionStatus: 'none',
          source: 'navigation',
          sourceVersion: '1.0.0',
          timestamp: new Date().toISOString(),
        };
      },
    } as unknown as AuditorContext;

    const output = await createNavigationAuditor().run(context, new AbortController().signal);
    expect(output.results).toHaveLength(1);
    expect(output.results[0]?.outcome).toBe('scanner-error');
    expect(output.results[0]?.evidenceIds).toContain('ev-1');
    expect(context.observations.crawlLedger?.entries.some(
      (entry) => entry.failureKind === 'timeout',
    )).toBe(true);
    expect(JSON.parse(saved[0]!.content)).toMatchObject({
      status: 200,
      pageErrors: ['runtime error'],
      consoleErrors: [{ type: 'error', text: 'console error' }],
      responseCount: 3,
    });
  });
});
