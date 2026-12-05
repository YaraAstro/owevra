import { mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import { WorkerBroker } from '../packages/core/dist/index.js';
import { ApprovalRecord } from '../packages/schema/dist/index.js';
import { captureApprovedHar } from '../workers/browser/dist/capture-har.js';

describe('T31 brokered passive HAR capture', () => {
  it('records bounded GET response data without cookie values and refuses off-scope redirects', async () => {
    const now = Date.now();
    const origin = 'https://staging.example.test';
    const config = loadConfigFromString(JSON.stringify({
      version: 1, profile: 'quick', target: { baseUrl: `${origin}/` },
      scope: { mode: 'staging', allowedOrigins: [origin], maxPages: 1,
        maxDepth: 0, maxRequests: 5, maxDurationMs: 30000, maxBytes: 1000000 },
      browsers: ['chromium'], viewports: [{ width: 375, height: 812 }],
      auditors: ['security'], evidence: { screenshots: 'never' },
    }), { format: 'json' }).config;
    const approval = ApprovalRecord.parse({
      approvalId: 'har-fixture-approval', project: 'fixture', operator: 'operator',
      permissionReference: 'WRITTEN-FIXTURE', permissionBasis: 'written-authorization',
      domainOwnershipOnly: false, environment: 'staging', allowedOrigins: [origin],
      allowedModes: ['passive'], allowedMethods: ['GET'],
      limits: { maxRequestsPerSecond: 5, maxRequests: 5, maxDurationMs: 30000,
        maxPages: 1, maxBytes: 1000000 }, permittedTestAccountRefs: [],
      issuedAt: new Date(now - 1000).toISOString(),
      expiresAt: new Date(now + 60000).toISOString(), revoked: false,
      reviewer: { reviewerId: 'fixture-reviewer', status: 'approved',
        reviewedAt: new Date(now - 1000).toISOString(), writtenApprovalRef: 'FIXTURE-REVIEW',
        approvedModes: ['passive'], approvedEgress: true },
    });
    const job = new WorkerBroker().prepareJob({
      jobId: 'job-har-fixture', runId: 'run-har-fixture', workerType: 'browser',
      config, approval, requestedMode: 'passive', requiresExternalEgress: true,
      ceilings: { cpus: 1, memoryMb: 512, pidsLimit: 128,
        timeoutMs: 30000, scratchLimitMb: 128 },
    });
    const dir = await mkdtemp(path.join(os.tmpdir(), 'owerva-har-capture-'));
    try {
      const outputPath = path.join(dir, 'input.har');
      const captured = await captureApprovedHar({ job, liveApproval: approval, outputPath,
        brokerFetch: async ({ url, method }) => {
          expect(url.toString()).toBe(`${origin}/`);
          expect(method).toBe('GET');
          return { status: 200, headers: {
            'content-type': 'text/html', 'set-cookie': 'session=hidden-value; Secure; HttpOnly',
          }, body: Buffer.from('<html><body>fixture</body></html>') };
        },
      });
      expect(captured.entries).toBe(1);
      const har = await readFile(outputPath, 'utf8');
      expect(har).not.toContain('hidden-value');
      expect(har).toContain('session=[redacted]; Secure; HttpOnly');
      const redirectedPath = path.join(dir, 'redirect.har');
      await expect(captureApprovedHar({ job, liveApproval: approval,
        outputPath: redirectedPath, brokerFetch: async () => ({
          status: 302, headers: { location: 'https://other.example.test/private' },
          body: Buffer.alloc(0),
        }),
      })).rejects.toThrow('scope denied');
      await expect(stat(redirectedPath)).rejects.toThrow();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
