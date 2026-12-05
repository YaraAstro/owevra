import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { afterEach, describe, expect, it } from 'vitest';
import {
  compareRuns,
  computeFindingFingerprint,
} from '../packages/findings/dist/index.js';
import {
  PolicyThresholdConfigSchema,
  evaluatePolicy,
} from '../packages/policy/dist/index.js';
import {
  categoryForRule,
  formatCanonicalJsonReport,
  formatHtmlReport,
  toPortableEvidenceHref,
} from '../packages/reporters/dist/index.js';
import type { AuditResult, Finding } from '../packages/schema/dist/index.js';

const execFileAsync = promisify(execFile);
const CLI_ENTRY = path.resolve('apps/cli/dist/index.js');
const tempDirs: string[] = [];

afterEach(async () => {
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
  );
});

async function makeTempDir() {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'owerva-t16-'));
  tempDirs.push(dir);
  return dir;
}

const ENV_MOBILE = {
  browser: 'chromium' as const,
  viewport: { width: 375, height: 812 },
};

function makeFinding(overrides: Partial<Finding> = {}): Finding {
  return {
    observationId: 'obs-1',
    ruleId: 'OWERVA-VISUAL-OVERFLOW',
    ruleVersion: '1.0.0',
    targetId: 'http://127.0.0.1:4173/overflow',
    location: { url: 'http://127.0.0.1:4173/overflow', selector: 'div.wide' },
    environment: ENV_MOBILE,
    severity: 'high',
    confidence: 'high',
    verification: 'verified',
    lifecycle: 'open',
    evidenceIds: ['ev-1'],
    expected: 'scrollWidth <= clientWidth',
    actual: 'scrollWidth 1200px > 375px',
    remediation: 'Constrain container width',
    ...overrides,
  };
}

describe('findings fingerprints, comparisons, policy, and reporters', () => {
  it('computes stable fingerprints from structured identity rather than prose', () => {
    const f1 = makeFinding({ actual: 'Measured 1200px' });
    const f2 = makeFinding({
      actual: 'Completely different prose description',
      remediation: 'Different remediation',
    });
    const f3 = makeFinding({
      location: { url: 'http://127.0.0.1:4173/overflow', selector: 'main > p' },
    });

    expect(computeFindingFingerprint(f1)).toBe(computeFindingFingerprint(f2));
    expect(computeFindingFingerprint(f1)).not.toBe(computeFindingFingerprint(f3));
  });

  it('does not label findings as new when live run configurations differ', () => {
    const baseline: AuditResult = {
      runId: 'run-base', results: [], findings: [], coverage: [], artifacts: [],
    };
    const latest: AuditResult = {
      runId: 'run-latest', results: [], findings: [makeFinding()], coverage: [], artifacts: [],
    };
    const comparison = compareRuns({
      baseline,
      latest,
      baselineMeta: { runId: baseline.runId, configDigest: 'a'.repeat(64) },
      latestMeta: { runId: latest.runId, configDigest: 'b'.repeat(64) },
    });
    expect(comparison.comparable).toBe(false);
    expect(comparison.counts.new).toBe(0);
    expect(comparison.counts.incomparable).toBe(1);
    expect(comparison.items[0]?.category).toBe('incomparable');
  });

  it('resolves findings only when matching rule ran and passed; marks vanished findings incomparable on scanner error', () => {
    const fOverflow = makeFinding();
    const fpOverflow = computeFindingFingerprint(fOverflow);

    const baseline: AuditResult = {
      runId: 'run-base',
      results: [
        {
          ruleId: 'OWERVA-VISUAL-OVERFLOW',
          ruleVersion: '1.0.0',
          targetId: 'http://127.0.0.1:4173/overflow',
          outcome: 'failed',
          evidenceIds: ['ev-1'],
        },
      ],
      findings: [fOverflow],
      coverage: [
        {
          targetId: 'http://127.0.0.1:4173/overflow',
          ruleId: 'OWERVA-VISUAL-OVERFLOW',
          environment: ENV_MOBILE,
          planned: true,
          outcome: 'failed',
        },
      ],
      artifacts: [],
    };

    // Case 1: Latest ran and passed -> resolved
    const latestPassed: AuditResult = {
      runId: 'run-latest-ok',
      results: [
        {
          ruleId: 'OWERVA-VISUAL-OVERFLOW',
          ruleVersion: '1.0.0',
          targetId: 'http://127.0.0.1:4173/overflow',
          outcome: 'passed',
          evidenceIds: [],
        },
      ],
      findings: [],
      coverage: [
        {
          targetId: 'http://127.0.0.1:4173/overflow',
          ruleId: 'OWERVA-VISUAL-OVERFLOW',
          environment: ENV_MOBILE,
          planned: true,
          outcome: 'passed',
        },
      ],
      artifacts: [],
    };

    const resolvedCmp = compareRuns({
      baseline,
      latest: latestPassed,
      baselineMeta: { runId: 'run-base', configDigest: 'a'.repeat(64), toolVersion: '0.1.0' },
      latestMeta: { runId: 'run-latest-ok', configDigest: 'a'.repeat(64), toolVersion: '0.1.0' },
    });
    expect(resolvedCmp.comparable).toBe(true);
    expect(resolvedCmp.counts.resolved).toBe(1);
    expect(resolvedCmp.items[0]?.fingerprint).toBe(fpOverflow);

    // Case 2: Latest had scanner-error -> NEVER resolved, marked incomparable
    const latestErrored: AuditResult = {
      runId: 'run-latest-err',
      results: [
        {
          ruleId: 'OWERVA-VISUAL-OVERFLOW',
          ruleVersion: '1.0.0',
          targetId: 'http://127.0.0.1:4173/overflow',
          outcome: 'scanner-error',
          evidenceIds: [],
          reason: 'Browser crashed',
        },
      ],
      findings: [],
      coverage: [
        {
          targetId: 'http://127.0.0.1:4173/overflow',
          ruleId: 'OWERVA-VISUAL-OVERFLOW',
          environment: ENV_MOBILE,
          planned: true,
          outcome: 'scanner-error',
          reason: 'Browser crashed',
        },
      ],
      artifacts: [],
    };

    const errCmp = compareRuns({
      baseline,
      latest: latestErrored,
      latestMeta: { runId: 'run-latest-err', state: 'failed' },
    });
    expect(errCmp.comparable).toBe(false);
    expect(errCmp.counts.resolved).toBe(0);
    expect(errCmp.counts.incomparable).toBe(1);
  });

  it('evaluates policy outcomes: pass, fail, inconclusive, expired suppressions, and non-suppressible scope failures', () => {
    const fHigh = makeFinding({ severity: 'high' });
    const fpHigh = computeFindingFingerprint(fHigh);
    const fScope = makeFinding({ ruleId: 'scope.origin-violation', severity: 'high' });
    const fpScope = computeFindingFingerprint(fScope);

    // Incomplete required coverage -> inconclusive (exit 3) even if findings empty
    const inconclusive = evaluatePolicy({
      result: {
        runId: 'r-inc',
        results: [],
        findings: [],
        coverage: [
          {
            targetId: 'http://127.0.0.1:4173/good',
            ruleId: 'OWERVA-VISUAL-OVERFLOW',
            environment: ENV_MOBILE,
            planned: true,
            outcome: 'not-tested',
            reason: 'Timed out',
          },
        ],
        artifacts: [],
      },
    });
    expect(inconclusive.outcome).toBe('inconclusive');
    expect(inconclusive.exitCode).toBe(3);

    // Expired suppression does not suppress
    const expiredCfg = PolicyThresholdConfigSchema.parse({
      version: 1,
      suppressions: [
        {
          fingerprint: fpHigh,
          reason: 'Old waiver',
          expiresAt: '2020-01-01T00:00:00.000Z',
        },
      ],
    });
    const expiredEval = evaluatePolicy({
      result: {
        runId: 'r-exp',
        results: [],
        findings: [fHigh],
        coverage: [],
        artifacts: [],
      },
      policyConfig: expiredCfg,
      now: new Date('2026-11-28T00:00:00.000Z'),
    });
    expect(expiredEval.outcome).toBe('fail');
    expect(expiredEval.exitCode).toBe(1);
    expect(expiredEval.expiredSuppressions).toHaveLength(1);

    // Scope failure cannot be suppressed even with active future suppression
    const scopeSupCfg = PolicyThresholdConfigSchema.parse({
      version: 1,
      suppressions: [
        {
          fingerprint: fpScope,
          reason: 'Attempt to suppress scope failure',
          expiresAt: '2030-01-01T00:00:00.000Z',
        },
      ],
    });
    const scopeEval = evaluatePolicy({
      result: {
        runId: 'r-scope',
        results: [],
        findings: [fScope],
        coverage: [],
        artifacts: [],
      },
      policyConfig: scopeSupCfg,
      now: new Date('2026-11-28T00:00:00.000Z'),
    });
    expect(scopeEval.outcome).toBe('fail');
    expect(scopeEval.suppressedFindings).toHaveLength(0);
    expect(scopeEval.activeFindings).toHaveLength(1);
  });

  it('renders canonical JSON and offline HTML with escaped hostile text, portable links, and no security percentage', () => {
    expect(toPortableEvidenceHref('../secret.txt')).toBeNull();
    expect(toPortableEvidenceHref('/etc/passwd')).toBeNull();
    expect(toPortableEvidenceHref('evidence\\screenshot\\0001.png')).toBe(
      'evidence/screenshot/0001.png',
    );

    const hostileFinding = makeFinding({
      actual: '<script>alert(1)</script> =CMD("calc")',
      location: {
        url: 'http://127.0.0.1:4173/hostile',
        selector: 'p[data-x="<img src=x onerror=alert(1)>"]',
      },
    });

    const html = formatHtmlReport({
      result: {
        runId: 'run-html-1',
        results: [],
        findings: [hostileFinding],
        coverage: [],
        artifacts: [
          {
            id: 'ev-1',
            runId: 'run-html-1',
            kind: 'screenshot',
            mime: 'image/png',
            bytes: 123,
            sha256: 'a'.repeat(64),
            relativeKey: 'evidence/screenshot/0001.png',
            redactionStatus: 'none',
            timestamp: '2026-11-28T00:00:00.000Z',
            source: 'responsive-auditor',
            sourceVersion: '1.0.0',
          },
        ],
      },
    });

    expect(html).not.toContain('<script>');
    expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(html).toContain('evidence/screenshot/0001.png');
    expect(html.toLowerCase()).not.toContain('security score');

    const jsonA = formatCanonicalJsonReport({ b: 1, a: { z: 2, y: 3 } });
    const jsonB = formatCanonicalJsonReport({ a: { y: 3, z: 2 }, b: 1 });
    expect(jsonA).toBe(jsonB);
  });

  it('groups findings and coverage into offline category controls without losing unknown rules', () => {
    expect(categoryForRule('OWERVA-SEC-CSP')).toBe('security');
    expect(categoryForRule('OWERVA-A11Y-COLOR-CONTRAST')).toBe('accessibility');
    expect(categoryForRule('OWERVA-EXP-STATEFUL-A11Y')).toBe('accessibility');
    expect(categoryForRule('CUSTOM-CHECK')).toBe('other');
    const html = formatHtmlReport({
      result: {
        runId: 'category-fixture', results: [], artifacts: [],
        findings: [
          makeFinding({ observationId: 'sec', ruleId: 'OWERVA-SEC-CSP', evidenceIds: [] }),
          makeFinding({ observationId: 'visual', ruleId: 'OWERVA-VISUAL-OVERFLOW', evidenceIds: [] }),
          makeFinding({ observationId: 'other', ruleId: 'CUSTOM-CHECK', evidenceIds: [] }),
        ],
        coverage: [{
          targetId: 'http://127.0.0.1:4173/fixture', ruleId: 'OWERVA-SEC-CSP',
          environment: ENV_MOBILE, planned: true, outcome: 'failed',
        }],
      },
    });
    expect(html).toContain('name="report-category"');
    expect(html).toContain('#report-security:checked ~ #panel-security { display: block; }');
    const securityPanel = html.split('id="panel-security">')[1]?.split('</div>')[0];
    expect(securityPanel).toContain('OWERVA-SEC-CSP');
    expect(securityPanel).not.toContain('OWERVA-VISUAL-OVERFLOW');
    expect(html.split('id="panel-other">')[1]?.split('</div>')[0]).toContain('CUSTOM-CHECK');
  });

  it('executes CLI compare and report subcommands against saved results.json files', async () => {
    const dir = await makeTempDir();
    const basePath = path.join(dir, 'base.json');
    const latestPath = path.join(dir, 'latest.json');
    const htmlOutPath = path.join(dir, 'report.html');

    const baseResult: AuditResult = {
      runId: 'run-base',
      results: [
        {
          ruleId: 'OWERVA-VISUAL-OVERFLOW',
          ruleVersion: '1.0.0',
          targetId: 'http://127.0.0.1:4173/overflow',
          outcome: 'failed',
          evidenceIds: ['ev-1'],
        },
      ],
      findings: [makeFinding()],
      coverage: [
        {
          targetId: 'http://127.0.0.1:4173/overflow',
          ruleId: 'OWERVA-VISUAL-OVERFLOW',
          environment: ENV_MOBILE,
          planned: true,
          outcome: 'failed',
        },
      ],
      artifacts: [],
    };

    const latestResult: AuditResult = {
      runId: 'run-latest',
      results: [
        {
          ruleId: 'OWERVA-VISUAL-OVERFLOW',
          ruleVersion: '1.0.0',
          targetId: 'http://127.0.0.1:4173/overflow',
          outcome: 'passed',
          evidenceIds: [],
        },
      ],
      findings: [],
      coverage: [
        {
          targetId: 'http://127.0.0.1:4173/overflow',
          ruleId: 'OWERVA-VISUAL-OVERFLOW',
          environment: ENV_MOBILE,
          planned: true,
          outcome: 'passed',
        },
      ],
      artifacts: [],
    };

    await writeFile(basePath, JSON.stringify(baseResult), 'utf8');
    await writeFile(latestPath, JSON.stringify(latestResult), 'utf8');

    const cmpOut = await execFileAsync(process.execPath, [
      CLI_ENTRY,
      'compare',
      basePath,
      latestPath,
      '--format',
      'json',
    ]);
    const parsedCmp = JSON.parse(cmpOut.stdout);
    expect(parsedCmp.comparison.counts.resolved).toBe(1);
    expect(parsedCmp.policy.outcome).toBe('pass');

    await execFileAsync(process.execPath, [
      CLI_ENTRY,
      'report',
      latestPath,
      '--format',
      'html',
      '--out',
      htmlOutPath,
    ]);
    const reportOut = await execFileAsync(process.execPath, [
      CLI_ENTRY,
      'report',
      latestPath,
      '--format',
      'html',
    ]);
    expect(reportOut.stdout).toContain('<!doctype html>');
    expect(reportOut.stdout).toContain('run-latest');
  }, 30_000);
});
