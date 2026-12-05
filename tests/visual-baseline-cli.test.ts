import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { createPendingBaseline } from '../packages/auditors/visual/dist/index.js';
import { VisualBaseline } from '../packages/schema/dist/index.js';

describe('visual baseline review CLI', () => {
  it('requires a matching candidate image and records separate approve/reject decisions', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'owerva-visual-review-'));
    try {
      const image = Buffer.from('fixture-image-bytes');
      const pending = createPendingBaseline({
        baselineId: 'fixture-candidate', approvedRunId: 'fixture-run', target: 'http://127.0.0.1:4173/visual-clean',
        scenario: 'default', state: 'default', browser: 'chromium', browserVersion: 'fixture',
        viewport: { width: 800, height: 600 }, captureBuffer: image,
      });
      const candidatePath = path.join(dir, 'candidate.json');
      const imagePath = path.join(dir, 'candidate.png');
      await writeFile(candidatePath, JSON.stringify(pending));
      await writeFile(imagePath, image);
      const cli = path.resolve('apps/cli/dist/index.js');
      const run = (decision: string, output: string) => execFileSync(process.execPath, [
        cli, 'visual-baseline-review', candidatePath, '--image', imagePath,
        '--decision', decision, '--actor', 'fixture-owner', '--reason', 'Reviewed fixture screenshot', '--output', output,
      ], { encoding: 'utf8' });
      const approvedPath = path.join(dir, 'approved.json');
      run('approve', approvedPath);
      const approved = VisualBaseline.parse(JSON.parse(await readFile(approvedPath, 'utf8')));
      expect(approved.approval.status).toBe('approved');
      expect(approved.approval.history[0]?.actor).toBe('fixture-owner');
      const rejectedPath = path.join(dir, 'rejected.json');
      run('reject', rejectedPath);
      const rejected = VisualBaseline.parse(JSON.parse(await readFile(rejectedPath, 'utf8')));
      expect(rejected.approval.status).toBe('rejected');

      const revisionImage = Buffer.from('changed-fixture-image-bytes');
      const revisionPath = path.join(dir, 'revision-candidate.json');
      const revisionImagePath = path.join(dir, 'revision-candidate.png');
      await writeFile(revisionPath, JSON.stringify(createPendingBaseline({
        baselineId: 'new-run-candidate', approvedRunId: 'fixture-run-2',
        target: pending.target, scenario: pending.scenario, state: pending.state,
        browser: pending.browser, browserVersion: pending.browserVersion,
        viewport: pending.viewport, captureBuffer: revisionImage,
      })));
      await writeFile(revisionImagePath, revisionImage);
      const revisionOutput = path.join(dir, 'approved-revision.json');
      execFileSync(process.execPath, [
        cli, 'visual-baseline-review', revisionPath, '--image', revisionImagePath,
        '--decision', 'approve', '--actor', 'fixture-owner', '--reason', 'Approved fixture redesign',
        '--previous', approvedPath, '--previous-image', imagePath, '--output', revisionOutput,
      ]);
      const revision = VisualBaseline.parse(JSON.parse(await readFile(revisionOutput, 'utf8')));
      expect(revision.baselineId).toBe(approved.baselineId);
      expect(revision.approval.history).toHaveLength(2);
      expect(revision.approval.history[1]?.previousHash).toBe(approved.captureHash);
      expect(revision.captureHash).not.toBe(approved.captureHash);
      const rejectedRevisionPath = path.join(dir, 'rejected-revision.json');
      execFileSync(process.execPath, [
        cli, 'visual-baseline-review', revisionPath, '--image', revisionImagePath,
        '--decision', 'reject', '--actor', 'fixture-owner', '--reason', 'Rejected fixture redesign',
        '--previous', approvedPath, '--previous-image', imagePath, '--output', rejectedRevisionPath,
      ]);
      const rejectedRevision = VisualBaseline.parse(JSON.parse(await readFile(rejectedRevisionPath, 'utf8')));
      expect(rejectedRevision.approval.status).toBe('rejected');
      expect(rejectedRevision.approval.history).toHaveLength(2);
      expect(rejectedRevision.approval.history[1]?.previousHash).toBe(approved.captureHash);
      expect(VisualBaseline.parse(JSON.parse(await readFile(approvedPath, 'utf8'))).approval.status).toBe('approved');

      const mismatchedPath = path.join(dir, 'mismatched-candidate.json');
      await writeFile(mismatchedPath, JSON.stringify(createPendingBaseline({
        baselineId: 'mismatch', approvedRunId: 'fixture-run-3',
        target: 'http://127.0.0.1:4173/different', scenario: pending.scenario, state: pending.state,
        browser: pending.browser, browserVersion: pending.browserVersion,
        viewport: pending.viewport, captureBuffer: revisionImage,
      })));
      expect(() => execFileSync(process.execPath, [
        cli, 'visual-baseline-review', mismatchedPath, '--image', revisionImagePath,
        '--decision', 'approve', '--actor', 'fixture-owner', '--reason', 'Wrong target',
        '--previous', approvedPath, '--previous-image', imagePath,
        '--output', path.join(dir, 'invalid-revision.json'),
      ], { stdio: 'pipe' })).toThrow();
      await writeFile(imagePath, Buffer.from('wrong-image'));
      expect(() => run('approve', path.join(dir, 'invalid.json'))).toThrow();
      expect(() => execFileSync(process.execPath, [
        cli, 'visual-baseline-review', revisionPath, '--image', revisionImagePath,
        '--decision', 'approve', '--actor', 'fixture-owner', '--reason', 'Wrong previous image',
        '--previous', approvedPath, '--previous-image', imagePath,
        '--output', path.join(dir, 'invalid-hash.json'),
      ], { stdio: 'pipe' })).toThrow();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }, 20_000);
});
