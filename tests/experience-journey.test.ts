import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  executeJourney,
  loadJourneyFromYaml,
  RULE_SR_MANUAL_CHECKLIST,
  validateJourneyPlan,
} from '../packages/auditors/experience/dist/index.js';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import { runAudit } from '../packages/core/dist/index.js';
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
  const dir = await mkdtemp(path.join(os.tmpdir(), 'owerva-journey-'));
  tempDirs.push(dir);
  return dir;
}

function makeScope(origin: string, mode: 'fixture' | 'staging' | 'production' = 'fixture') {
  const resolved = loadConfigFromString(
    JSON.stringify({
      version: 1,
      profile: 'fixture',
      target: { baseUrl: `${origin}/gallery` },
      scope: {
        mode,
        allowedOrigins: [origin],
        maxPages: 5,
        maxRequests: 100,
      },
    }),
    { format: 'json' },
  );
  const policy = createScopePolicy(resolved.config)!;
  const budget = new BudgetTracker(resolved.config.scope);
  return { policy, budget };
}

describe('scripted journeys and stateful accessibility (@owerva/auditor-experience)', () => {
  it('runs a configured read-only journey through the main audit report', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const artifactRoot = await makeTempDir();
    const resolvedConfig = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'fixture',
        target: { baseUrl: `${fixture.origin}/gallery` },
        scope: {
          mode: 'fixture',
          allowedOrigins: [fixture.origin],
          maxPages: 2,
          maxDepth: 0,
          maxRequests: 100,
          maxDurationMs: 60_000,
          maxBytes: 5_000_000,
        },
        browsers: ['chromium'],
        viewports: [{ width: 375, height: 812 }],
        auditors: ['navigation', 'experience'],
        journeys: [{
          version: 1,
          id: 'gallery-dialog',
          steps: [
            { action: 'navigate', path: '/gallery' },
            { action: 'wait-for-load', timeoutMs: 10_000 },
            { action: 'click', locator: { role: 'button', name: 'Open gallery' } },
            { action: 'assert-visible', locator: { role: 'dialog', name: 'Product gallery' } },
          ],
        }],
        evidence: { screenshots: 'never' },
      }),
      { format: 'json' },
    );
    const output = await runAudit({ resolvedConfig, artifactsRoot: artifactRoot });
    const journeyResult = output.result.results.find((result) =>
      result.ruleId === 'OWERVA-EXP-JOURNEY.gallery-dialog');
    expect(journeyResult?.outcome).toBe('passed');
    expect(journeyResult?.evidenceIds.length).toBeGreaterThan(0);
    expect(output.result.coverage.some((entry) =>
      entry.ruleId === 'OWERVA-EXP-JOURNEY.gallery-dialog' && entry.outcome === 'passed')).toBe(true);
  }, 20_000);

  it('reports generic console and page exceptions raised during an interaction', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const artifactRoot = await makeTempDir();
    const resolvedConfig = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'fixture',
        target: { baseUrl: `${fixture.origin}/journey-error` },
        scope: { mode: 'fixture', allowedOrigins: [fixture.origin], maxPages: 1,
          maxDepth: 0, maxRequests: 30, maxDurationMs: 30_000, maxBytes: 1_000_000 },
        browsers: ['chromium'],
        viewports: [{ width: 375, height: 812 }],
        auditors: ['experience'],
        journeys: [{ version: 1, id: 'error-interaction', steps: [
          { action: 'navigate', path: '/journey-error' },
          { action: 'click', locator: { role: 'button', name: 'Trigger error' } },
          { action: 'wait', durationMs: 100 },
        ] }],
        evidence: { screenshots: 'never' },
      }),
      { format: 'json' },
    );
    const output = await runAudit({ resolvedConfig, artifactsRoot: artifactRoot });
    const result = output.result.results.find((item) =>
      item.ruleId === 'OWERVA-EXP-JOURNEY.error-interaction');
    expect(result?.outcome).toBe('failed');
    expect(result?.reason).toContain('uncaught page-error');
    expect(result?.reason).toContain('console-error');
    expect(output.result.findings.some((finding) =>
      finding.ruleId === result?.ruleId && finding.actual.includes('console-error'))).toBe(true);
  }, 20_000);

  it('executes examples/journeys/gallery.yaml against /gallery, verifies focus/Escape/axe, and stores synthetic trace', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const runRoot = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-gallery-ok', runRoot });
    const scope = makeScope(fixture.origin, 'fixture');

    const yamlText = await readFile(
      path.resolve('examples/journeys/gallery.yaml'),
      'utf8',
    );
    const parsedGallery = loadJourneyFromYaml(yamlText);
    expect(parsedGallery.id).toBe('gallery-keyboard');
    expect(parsedGallery.steps).toHaveLength(5);

    // Run exact example contract first
    const baseOut = await executeJourney({
      runId: 'run-gallery-ok',
      baseUrl: fixture.origin,
      journey: parsedGallery,
      scope,
      recordTrace: true,
      recordEvidence: (ev) => store.put(ev),
    });

    expect(baseOut.outcome).toBe('passed');
    expect(baseOut.steps.every((s) => s.outcome === 'passed')).toBe(true);
    expect(baseOut.traceEvidence).toBeDefined();
    expect(baseOut.traceEvidence!.kind).toBe('trace');
    expect(baseOut.traceEvidence!.mime).toBe('application/zip');
    expect(baseOut.traceEvidence!.redactionStatus).toBe('not-applicable');
    const traceFileStat = await stat(
      path.join(runRoot, baseOut.traceEvidence!.relativeKey),
    );
    expect(traceFileStat.size).toBeGreaterThan(100);

    // Also verify focus, stateful axe-check after dialog opens, and focus restoration
    const extendedOut = await executeJourney({
      runId: 'run-gallery-focus',
      baseUrl: fixture.origin,
      journey: {
        version: 1,
        id: 'gallery-keyboard-a11y',
        steps: [
          { id: 'open-page', action: 'navigate', path: '/gallery' },
          {
            id: 'open-dialog',
            action: 'click',
            locator: { role: 'button', name: 'Open gallery' },
          },
          {
            id: 'dialog-visible',
            action: 'assert-visible',
            locator: { role: 'dialog', name: 'Product gallery' },
          },
          {
            id: 'focus-inside-dialog',
            action: 'assert-focus',
            locator: { role: 'button', name: 'Close gallery' },
          },
          {
            id: 'axe-dialog-open',
            action: 'axe-check',
            label: 'dialog-open',
          },
          { id: 'press-esc', action: 'press', key: 'Escape' },
          {
            id: 'dialog-hidden',
            action: 'assert-hidden',
            locator: { role: 'dialog', name: 'Product gallery' },
          },
          {
            id: 'focus-restored',
            action: 'assert-focus',
            locator: { role: 'button', name: 'Open gallery' },
          },
        ],
      },
      scope: makeScope(fixture.origin, 'fixture'),
      recordEvidence: (ev) => store.put(ev),
    });

    expect(extendedOut.steps.filter((s) => s.outcome === 'failed')).toEqual([]);
    expect(extendedOut.outcome).toBe('passed');
    expect(extendedOut.steps.every((s) => s.outcome === 'passed')).toBe(true);
    const checklist = extendedOut.findings.find(
      (f) => f.ruleId === RULE_SR_MANUAL_CHECKLIST,
    );
    expect(checklist).toBeDefined();
    expect(checklist!.verification).toBe('manual-review');
  }, 30_000);

  it('fails broken gallery on named step with screenshot and skips dependent steps', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const runRoot = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-gallery-broken', runRoot });

    const out = await executeJourney({
      runId: 'run-gallery-broken',
      baseUrl: fixture.origin,
      journey: {
        version: 1,
        id: 'gallery-broken',
        steps: [
          { id: 'nav', action: 'navigate', path: '/gallery-broken' },
          {
            id: 'open',
            action: 'click',
            locator: { role: 'button', name: 'Open gallery' },
          },
          {
            id: 'visible',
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
            id: 'dependent-focus',
            action: 'assert-focus',
            locator: { role: 'button', name: 'Open gallery' },
          },
        ],
      },
      scope: makeScope(fixture.origin, 'fixture'),
      recordEvidence: (ev) => store.put(ev),
    });

    expect(out.outcome).toBe('failed');
    const failed = out.steps.find((s) => s.stepId === 'expect-closed');
    expect(failed?.outcome).toBe('failed');
    expect(failed?.evidenceIds.length).toBeGreaterThan(0);

    const failureShots = out.artifacts.filter((a) => a.kind === 'screenshot');
    expect(failureShots.length).toBeGreaterThan(0);

    const dependent = out.steps.find((s) => s.stepId === 'dependent-focus');
    expect(dependent?.outcome).toBe('skipped');
    expect(dependent?.observed).toContain('expect-closed');
  }, 30_000);

  it('runs stateful axe-core after synthetic form validation state changes', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const runRoot = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-form-state', runRoot });

    const out = await executeJourney({
      runId: 'run-form-state',
      baseUrl: fixture.origin,
      journey: {
        version: 1,
        id: 'synthetic-form-validation',
        steps: [
          { id: 'nav-form', action: 'navigate', path: '/form' },
          {
            id: 'submit-empty',
            action: 'click',
            locator: { role: 'button', name: 'Submit form' },
          },
          {
            id: 'alert-visible',
            action: 'assert-visible',
            locator: { role: 'alert' },
          },
          {
            id: 'axe-validation-state',
            action: 'axe-check',
            label: 'validation-error-state',
          },
        ],
      },
      scope: makeScope(fixture.origin, 'fixture'),
      recordEvidence: (ev) => store.put(ev),
    });

    expect(out.outcome).toBe('passed');
    expect(out.steps.every((s) => s.outcome === 'passed')).toBe(true);
  }, 30_000);

  it('rejects unknown actions, raw scripts, out-of-scope URLs, and unauthorized writes before navigation', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(fixture.close);
    const runRoot = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-reject', runRoot });
    const scope = makeScope(fixture.origin, 'fixture');

    // 1. Unknown action type
    await expect(
      executeJourney({
        runId: 'run-reject-1',
        baseUrl: fixture.origin,
        journey: {
          version: 1,
          id: 'malicious-eval',
          steps: [{ action: 'eval', script: 'window.location="https://evil.test"' }],
        },
        scope,
        recordEvidence: (ev) => store.put(ev),
      }),
    ).rejects.toThrow();

    // 2. Raw script in navigation path
    expect(() =>
      validateJourneyPlan(
        {
          version: 1,
          id: 'js-uri',
          steps: [{ action: 'navigate', path: 'javascript:alert(1)' }],
        },
        { policy: scope.policy!, baseUrl: fixture.origin },
      ),
    ).toThrow(/unsafe raw script|scope policy/i);

    // 3. Out-of-scope navigation
    expect(() =>
      validateJourneyPlan(
        {
          version: 1,
          id: 'off-scope',
          steps: [{ action: 'navigate', path: 'https://evil.example.com/login' }],
        },
        { policy: scope.policy!, baseUrl: fixture.origin },
      ),
    ).toThrow(/scope policy/i);

    // 4. Write action without explicit authorization
    expect(() =>
      validateJourneyPlan(
        {
          version: 1,
          id: 'unauthorized-write',
          steps: [
            {
              action: 'fill',
              locator: { label: 'Email address' },
              value: 'test@example.com',
            },
          ],
        },
        {
          policy: scope.policy!,
          baseUrl: fixture.origin,
          allowWriteActions: false,
        },
      ),
    ).toThrow(/authorized/i);

    // Confirm zero requests hit the fixture server or budget
    expect(scope.budget.snapshot().requests).toBe(0);
  });
});
