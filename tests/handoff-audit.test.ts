import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { BridgeHandoff, ProvenanceLog, canonical, sha256 } from '../src/index.js';
import { assertBridgeRejects, createSyntheticWorkspace } from './helpers/syntheticFixture.js';

let tempRoot = '';

before(async () => {
  tempRoot = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), 'cb-core-audit-'));
});

after(async () => {
  if (tempRoot) {
    await fs.rm(tempRoot, { recursive: true, force: true });
  }
});

describe('multi-assistant handoff and hash-chained provenance audit log', () => {
  test('01. handoff survives reopening, binds consumer and snapshot, and completes usage receipt', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const p0 = ws.makePackage('0.1.0', null, 'Baseline', ws.at(0), ws.at(50_000));
    await ws.releasePackage(p0, { approved_at: ws.at(0) });

    const audit = new ProvenanceLog(path.join(ws.dir, 'audit'), () => ws.nowMs + 5000);
    const handoffDir = path.join(ws.dir, 'handoff');
    const r1 = ws.reader();
    const h1 = new BridgeHandoff(r1, handoffDir, () => ws.nowMs + 5000, audit);

    const started = await h1.start(ws.documentId, 'review-01');
    assert.equal(started.context_version, '0.1.0');

    // Reopen fresh instance after simulated restart
    const h2 = new BridgeHandoff(ws.reader(), handoffDir, () => ws.nowMs + 6000, audit);
    const inspected = await h2.inspect(ws.documentId, 'review-01');
    assert.equal(inspected.state, 'unfinished');

    const completed = await h2.complete(ws.documentId, 'review-01', {
      task_summary: 'Verified baseline statement',
      artifacts: ['docs/review.md'],
      next_step: 'ready_for_proposal',
      source_refs: ['arch-decision'],
    });
    assert.equal(completed.state, 'completed');

    const resumed = await ws.reader().resume(ws.documentId);
    assert.equal(resumed.usage_receipts.length, 1);
    assert.equal(resumed.usage_receipts[0].result_sha256, completed.result_sha256);
    assert.equal((await audit.verifyChain()).valid, true);
  });

  test('02. handoff marks interrupted task stale when snapshot advances and refuses completion', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const p0 = ws.makePackage('0.1.0', null, 'V0', ws.at(0), ws.at(1000));
    await ws.releasePackage(p0, { approved_at: ws.at(0) });

    let clockNow = ws.nowMs + 500;
    const handoffDir = path.join(ws.dir, 'handoff');
    const h = new BridgeHandoff(ws.reader(ws.consumerId, () => clockNow), handoffDir, () => clockNow);
    await h.start(ws.documentId, 'task-stale');

    clockNow = ws.nowMs + 5000;
    const p1 = ws.makePackage('0.2.0', p0.manifest_sha256, 'V1', ws.at(2000), ws.at(50_000));
    await ws.releasePackage(p1, { approved_at: ws.at(2000) });

    const state = await h.inspect(ws.documentId, 'task-stale');
    assert.equal(state.state, 'stale');
    await assertBridgeRejects(
      () =>
        h.complete(ws.documentId, 'task-stale', {
          task_summary: 'Late completion',
          artifacts: [],
          next_step: 'halt',
          source_refs: ['arch-decision'],
        }),
      'CONTEXT_CHANGED'
    );
  });

  test('03. handoff enforces assistant ownership and rejects tampered handoff records', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    ws.policy.consumers.push({
      consumer_id: 'assistant-beta',
      enabled: true,
      scopes: ['architecture'],
      document_ids: [ws.documentId],
    });
    const p0 = ws.makePackage('0.1.0', null, 'Shared', ws.at(0), ws.at(50_000));
    await ws.releasePackage(p0, {
      approved_at: ws.at(0),
      authorized_consumers: [ws.consumerId, 'assistant-beta'],
    });

    const handoffDir = path.join(ws.dir, 'handoff');
    const hA = new BridgeHandoff(ws.reader(ws.consumerId), handoffDir);
    await hA.start(ws.documentId, 'shared-task');

    const hB = new BridgeHandoff(ws.reader('assistant-beta'), handoffDir);
    await assertBridgeRejects(
      () =>
        hB.complete(ws.documentId, 'shared-task', {
          task_summary: 'Hijack attempt',
          artifacts: [],
          next_step: 'none',
          source_refs: ['arch-decision'],
        }),
      'HANDOFF_CONSUMER_MISMATCH'
    );

    const recordDir = path.join(handoffDir, sha256(canonical([ws.documentId, 'shared-task'])));
    await fs.writeFile(path.join(recordDir, 'started.json'), '{"corrupted":true}');
    await assertBridgeRejects(() => hA.inspect(ws.documentId, 'shared-task'), 'INVALID_HANDOFF_RECORD');
  });

  test('04. provenance log links predecessor hashes and detects single-byte tampering or gaps', async () => {
    const logDir = await fs.mkdtemp(path.join(tempRoot, 'prov-'));
    await fs.chmod(logDir, 0o700);
    let t = Date.UTC(2026, 5, 1, 10, 0, 0);
    const log = new ProvenanceLog(logDir, () => (t += 1000));

    const e0 = await log.append({
      phase: 'check_in',
      assistant_id: 'assistant-a',
      document_id: 'doc.status',
    });
    const e1 = await log.append({
      phase: 'read',
      assistant_id: 'assistant-a',
      document_id: 'doc.status',
      context_version: '0.1.0',
      manifest_sha256: 'a'.repeat(64),
    });
    assert.equal(e0.entry.predecessor_sha256, null);
    assert.equal(e1.entry.predecessor_sha256, e0.sha256);

    const verified = await log.verifyChain();
    assert.equal(verified.valid, true);
    if (verified.valid) {
      assert.equal(verified.count, 2);
      assert.equal(verified.head_sha256, e1.sha256);
    }

    // Tamper first entry content
    const files = (await fs.readdir(logDir)).sort();
    const firstFile = path.join(logDir, files[0]);
    const original = await fs.readFile(firstFile, 'utf8');
    await fs.writeFile(firstFile, original.replace('assistant-a', 'assistant-x'));

    const failed = await log.verifyChain();
    assert.equal(failed.valid, false);
    if (!failed.valid) {
      assert.equal(failed.error, 'AUDIT_HASH_MISMATCH');
      assert.equal(failed.failed_sequence, 0);
    }
  });

  test('05. provenance log rejects world/group-readable directories and symlinks', async () => {
    const publicDir = await fs.mkdtemp(path.join(tempRoot, 'public-log-'));
    await fs.chmod(publicDir, 0o755);
    const log = new ProvenanceLog(publicDir);
    await assertBridgeRejects(
      () =>
        log.append({
          phase: 'check_in',
          assistant_id: 'assistant-a',
          document_id: 'doc.status',
        }),
      'PRIVATE_LOG_REQUIRED'
    );

    const realDir = await fs.mkdtemp(path.join(tempRoot, 'real-log-'));
    await fs.chmod(realDir, 0o700);
    const symDir = path.join(tempRoot, 'sym-log');
    await fs.symlink(realDir, symDir);
    const symLog = new ProvenanceLog(symDir);
    await assertBridgeRejects(
      () =>
        symLog.append({
          phase: 'check_in',
          assistant_id: 'assistant-a',
          document_id: 'doc.status',
        }),
      'UNSAFE_PATH'
    );
  });

  test('06. provenance log detects deleted intermediate entry as INVALID_AUDIT_SEQUENCE', async () => {
    const logDir = await fs.mkdtemp(path.join(tempRoot, 'gap-log-'));
    await fs.chmod(logDir, 0o700);
    let t = Date.UTC(2026, 5, 1, 10, 0, 0);
    const log = new ProvenanceLog(logDir, () => (t += 1000));

    await log.append({ phase: 'check_in', assistant_id: 'assistant-a', document_id: 'doc.status' });
    await log.append({
      phase: 'read',
      assistant_id: 'assistant-a',
      document_id: 'doc.status',
      context_version: '0.1.0',
      manifest_sha256: 'a'.repeat(64),
    });
    const files = (await fs.readdir(logDir)).sort();
    await fs.unlink(path.join(logDir, files[0]));

    const verification = await log.verifyChain();
    assert.equal(verification.valid, false);
    if (!verification.valid) {
      assert.equal(verification.error, 'INVALID_AUDIT_SEQUENCE');
      assert.equal(verification.failed_sequence, 0);
    }
  });

  test('07. provenance log summary aggregates events accurately per assistant', async () => {
    const logDir = await fs.mkdtemp(path.join(tempRoot, 'sum-log-'));
    await fs.chmod(logDir, 0o700);
    let t = Date.UTC(2026, 5, 1, 10, 0, 0);
    const log = new ProvenanceLog(logDir, () => (t += 1000));

    await log.append({
      phase: 'read',
      assistant_id: 'assistant-a',
      document_id: 'doc.status',
      context_version: '0.1.0',
      manifest_sha256: 'b'.repeat(64),
    });
    await log.append({
      phase: 'policy_denied',
      assistant_id: 'assistant-b',
      document_id: 'doc.status',
      details: { reason: 'SCOPE_DENIED' },
    });

    const summary = await log.summary();
    assert.equal(summary.chain_valid, true);
    assert.equal(summary.total_events, 2);
    assert.equal(summary.by_assistant['assistant-a'].reads.length, 1);
    assert.equal(summary.by_assistant['assistant-b'].policy_denials, 1);
  });
});
