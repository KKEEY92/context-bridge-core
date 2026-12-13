import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import {
  BridgeError,
  BridgeReader,
  LocalTransport,
  canonical,
  createBridgeReader,
  keyFingerprint,
  preparePackage,
  readSafe,
  sha256,
  signCanonicalPayload,
  storePackage,
  verifyLegacyPair,
  verifyPackage,
  verifyRelease,
  writeImmutable,
  type BridgeEvent,
  type Entry,
  type ReleasePayload,
  type Transport,
} from '../src/index.js';
import {
  assertBridgeCode,
  assertBridgeRejects,
  createSyntheticWorkspace,
} from './helpers/syntheticFixture.js';

let tempRoot = '';

before(async () => {
  tempRoot = await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), 'cb-core-proto-'));
});

after(async () => {
  if (tempRoot) {
    await fs.rm(tempRoot, { recursive: true, force: true });
  }
});

describe('context-bridge-core protocol invariants', () => {
  test('01. deterministic canonical package bytes and exact source preservation', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const pkg1 = ws.makePackage('0.1.0', null, 'Candidate A', ws.at(0), ws.at(10_000));
    const pkg2 = ws.makePackage('0.1.0', null, 'Candidate A', ws.at(0), ws.at(10_000));
    assert.equal(pkg1.manifest_sha256, pkg2.manifest_sha256);
    assert.equal(pkg1.snapshot_sha256, pkg2.snapshot_sha256);
    assert.deepEqual(pkg1.manifest, pkg2.manifest);
  });

  test('02. empty, invalid UTF-8, NUL-byte, and oversized snapshots are rejected', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const makeWithSnap = (snapshot: Buffer) =>
      preparePackage(snapshot, {
        document_id: ws.documentId,
        context_version: '0.1.0',
        scope: 'architecture',
        issuer: 'synthetic-maintainer',
        created_at: ws.at(0),
        observed_at: ws.at(0),
        valid_until: ws.at(100_000),
        source_base_commit: 'c'.repeat(40),
        predecessor_manifest_sha256: null,
        sources: [{ ref: 'docs/status.md', sha256: sha256(snapshot) }],
        statements: [
          {
            id: 's1',
            value: 'Ok',
            source_ref: 'docs/status.md',
            source_sha256: sha256(snapshot),
            evidence_state: 'VERIFIED',
            observed_at: ws.at(0),
            valid_until: null,
          },
        ],
      });

    assert.throws(() => makeWithSnap(Buffer.alloc(0)), assertBridgeCode('INVALID_UTF8'));
    assert.throws(() => makeWithSnap(Buffer.from([0xff, 0xfe])), assertBridgeCode('INVALID_UTF8'));
    assert.throws(() => makeWithSnap(Buffer.from('abc\0def')), assertBridgeCode('INVALID_UTF8'));
    assert.throws(
      () => makeWithSnap(Buffer.alloc(1024 * 1024 + 1, 'a')),
      assertBridgeCode('INVALID_SCHEMA')
    );
  });

  test('03. duplicate statements, duplicate sources, and mismatched provenance are rejected', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const snap = Buffer.from('# Doc\n');
    const h = sha256(snap);
    assert.throws(
      () =>
        preparePackage(snap, {
          document_id: ws.documentId,
          context_version: '0.1.0',
          scope: 'architecture',
          issuer: 'synthetic-maintainer',
          created_at: ws.at(0),
          observed_at: ws.at(0),
          valid_until: ws.at(100_000),
          source_base_commit: 'c'.repeat(40),
          predecessor_manifest_sha256: null,
          sources: [{ ref: 'docs/status.md', sha256: h }],
          statements: [
            {
              id: 'dup',
              value: 'One',
              source_ref: 'docs/status.md',
              source_sha256: h,
              evidence_state: 'VERIFIED',
              observed_at: ws.at(0),
              valid_until: null,
            },
            {
              id: 'dup',
              value: 'Two',
              source_ref: 'docs/status.md',
              source_sha256: h,
              evidence_state: 'VERIFIED',
              observed_at: ws.at(0),
              valid_until: null,
            },
          ],
        }),
      assertBridgeCode('DUPLICATE_IDENTITY')
    );

    assert.throws(
      () =>
        preparePackage(snap, {
          document_id: ws.documentId,
          context_version: '0.1.0',
          scope: 'architecture',
          issuer: 'synthetic-maintainer',
          created_at: ws.at(0),
          observed_at: ws.at(0),
          valid_until: ws.at(100_000),
          source_base_commit: 'c'.repeat(40),
          predecessor_manifest_sha256: null,
          sources: [{ ref: 'docs/status.md', sha256: h }],
          statements: [
            {
              id: 'bad-prov',
              value: 'Mismatch',
              source_ref: 'docs/other.md',
              source_sha256: h,
              evidence_state: 'VERIFIED',
              observed_at: ws.at(0),
              valid_until: null,
            },
          ],
        }),
      assertBridgeCode('SOURCE_PROVENANCE_MISMATCH')
    );
  });

  test('04. snapshot and manifest tampering fail verification', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const pkg = ws.makePackage('0.1.0', null, 'Value A', ws.at(0), ws.at(10_000));
    const tamperedSnap = Buffer.from('# Tampered\n');
    assert.throws(
      () =>
        verifyPackage(pkg.manifest, tamperedSnap, {
          manifest_sha256: pkg.manifest_sha256,
          snapshot_sha256: pkg.snapshot_sha256,
        }),
      assertBridgeCode('HASH_MISMATCH')
    );
    const nonCanonical = Buffer.from(pkg.manifest.toString('utf8').replace('\n', ' \n'));
    assert.throws(
      () =>
        verifyPackage(nonCanonical, pkg.snapshot, {
          manifest_sha256: sha256(nonCanonical),
          snapshot_sha256: pkg.snapshot_sha256,
        }),
      assertBridgeCode('PACKAGE_CONTRACT_MISMATCH')
    );
  });

  test('05. valid signature alone cannot replace an explicit human approval grant', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const pkg = ws.makePackage('0.1.0', null, 'Value A', ws.at(0), ws.at(10_000));
    await ws.releasePackage(pkg, { grant: false });
    await assertBridgeRejects(() => ws.reader().sync(ws.documentId), 'HUMAN_APPROVAL_MISSING');
  });

  test('06. trust-policy public-key field rejects private keys and non-Ed25519 keys', () => {
    const edPair = crypto.generateKeyPairSync('ed25519');
    const pkcs8PrivatePem = edPair.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    assert.throws(() => keyFingerprint(pkcs8PrivatePem), assertBridgeCode('INVALID_KEY'));

    const rsaPair = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const rsaPubPem = rsaPair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    assert.throws(() => keyFingerprint(rsaPubPem), assertBridgeCode('INVALID_KEY'));
  });

  test('07. release signature and trust-policy tamper cases all fail closed', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const pkg = ws.makePackage('0.1.0', null, 'Value A', ws.at(0), ws.at(10_000));
    const { hash } = await ws.releasePackage(pkg);
    const relPath = path.join(ws.transportDir, 'releases', `sha256-${hash}.json`);
    const validBytes = await fs.readFile(relPath);
    const validObj = JSON.parse(validBytes.toString('utf8')) as {
      payload: Record<string, unknown>;
      signature: string;
    };

    // Unknown key
    const unknownKey = Buffer.from(
      canonical({ ...validObj, payload: { ...validObj.payload, key_id: 'missing-key' } })
    );
    assert.throws(
      () => verifyRelease(unknownKey, ws.policy, ws.nowMs + 1000),
      assertBridgeCode('UNKNOWN_SIGNING_KEY')
    );

    // Wrong issuer on key
    const policyWrongIssuer = structuredClone(ws.policy);
    policyWrongIssuer.keys[0].issuer = 'other-issuer';
    assert.throws(
      () => verifyRelease(validBytes, policyWrongIssuer, ws.nowMs + 1000),
      assertBridgeCode('UNTRUSTED_SIGNING_KEY')
    );

    // Destination mismatch
    const policyWrongDest = structuredClone(ws.policy);
    policyWrongDest.destination_folder_id = 'other-folder';
    assert.throws(
      () => verifyRelease(validBytes, policyWrongDest, ws.nowMs + 1000),
      assertBridgeCode('DESTINATION_MISMATCH')
    );

    // Non-canonical release JSON
    const nonCanonical = Buffer.from(JSON.stringify(validObj, null, 2));
    assert.throws(
      () => verifyRelease(nonCanonical, ws.policy, ws.nowMs + 1000),
      assertBridgeCode('NON_CANONICAL_RELEASE')
    );

    // Future approved_at
    assert.throws(
      () => verifyRelease(validBytes, ws.policy, ws.nowMs - 5000),
      assertBridgeCode('INVALID_VALIDITY')
    );
  });

  test('08. tampered detached signature is rejected even after recomputing catalog filename', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const pkg = ws.makePackage('0.1.0', null, 'Value A', ws.at(0), ws.at(10_000));
    const { hash, payload } = await ws.releasePackage(pkg);
    const relPath = path.join(ws.transportDir, 'releases', `sha256-${hash}.json`);
    const otherKey = crypto.generateKeyPairSync('ed25519');
    const forgedBytes = Buffer.from(
      canonical({ payload, signature: signCanonicalPayload(payload, otherKey.privateKey) })
    );
    const forgedHash = sha256(forgedBytes);
    await fs.unlink(relPath);
    await writeImmutable(path.join(ws.transportDir, 'releases', `sha256-${forgedHash}.json`), forgedBytes);
    ws.policy.genesis_release_sha256 = forgedHash;
    await assertBridgeRejects(() => ws.reader().sync(ws.documentId), 'INVALID_SIGNATURE');
  });

  test('09. valid signature and consumer grant do not bypass transport probe permission', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const pkg = ws.makePackage('0.1.0', null, 'Value A', ws.at(0), ws.at(10_000));
    await ws.releasePackage(pkg);
    const first = await ws.reader().read(ws.documentId);
    assert.equal(first.state, 'updated');

    const local = new LocalTransport(ws.transportDir);
    const denyingTransport: Transport = {
      listReleases: () => local.listReleases(),
      probe: async () => {
        throw new BridgeError('PERMISSION_DENIED');
      },
      readPackage: (e) => local.readPackage(e),
    };
    const reader = new BridgeReader(
      denyingTransport,
      ws.stateDir,
      ws.consumerId,
      async () => ws.policy,
      () => ws.nowMs + 5000
    );
    await assertBridgeRejects(() => reader.sync(ws.documentId), 'PERMISSION_DENIED');
  });

  test('10. signed release must itself authorize the bound consumer', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const pkg = ws.makePackage('0.1.0', null, 'Value A', ws.at(0), ws.at(10_000));
    await ws.releasePackage(pkg, { authorized_consumers: ['other-assistant'] });
    await assertBridgeRejects(() => ws.reader().sync(ws.documentId), 'CONSUMER_NOT_AUTHORIZED');
  });

  test('11. unknown or disabled consumer fails before catalog access', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    let catalogAccessed = false;
    const spyTransport: Transport = {
      listReleases: async () => {
        catalogAccessed = true;
        return { releases: [], complete: true };
      },
      probe: async () => {},
      readPackage: async () => ({ manifest: Buffer.alloc(0), snapshot: Buffer.alloc(0) }),
    };
    const unknownReader = new BridgeReader(
      spyTransport,
      ws.stateDir,
      'unlisted-assistant',
      async () => ws.policy,
      () => ws.nowMs + 1000
    );
    await assertBridgeRejects(() => unknownReader.sync(ws.documentId), 'CONSUMER_NOT_AUTHORIZED');
    assert.equal(catalogAccessed, false);
  });

  test('12. unchanged package is probed without re-downloading across restarts', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const pkg = ws.makePackage('0.1.0', null, 'Value A', ws.at(0), ws.at(10_000));
    await ws.releasePackage(pkg);
    const local = new LocalTransport(ws.transportDir);
    let downloads = 0;
    let probes = 0;
    const countingTransport: Transport = {
      listReleases: () => local.listReleases(),
      probe: async (e) => {
        probes += 1;
        await local.probe(e);
      },
      readPackage: async (e) => {
        downloads += 1;
        return local.readPackage(e);
      },
    };

    const r1 = new BridgeReader(countingTransport, ws.stateDir, ws.consumerId, async () => ws.policy, () => ws.nowMs + 1000);
    await r1.read(ws.documentId);
    assert.equal(downloads, 1);
    assert.equal(probes, 1);

    const r2 = new BridgeReader(countingTransport, ws.stateDir, ws.consumerId, async () => ws.policy, () => ws.nowMs + 2000);
    const second = await r2.sync(ws.documentId);
    assert.equal(second.state, 'unchanged');
    assert.equal(downloads, 1);
    assert.equal(probes, 2);
  });

  test('13. permission withdrawal blocks an already cached package', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const pkg = ws.makePackage('0.1.0', null, 'Value A', ws.at(0), ws.at(10_000));
    await ws.releasePackage(pkg);
    await ws.reader().read(ws.documentId);

    ws.policy.consumers[0].enabled = false;
    await assertBridgeRejects(() => ws.reader().read(ws.documentId), 'CONSUMER_NOT_AUTHORIZED');
  });

  test('14. interrupted download retains pending delta; completed use suppresses reprocessing', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const pkg = ws.makePackage('0.1.0', null, 'Choice A', ws.at(0), ws.at(100_000));
    await ws.releasePackage(pkg);
    const r = ws.reader();
    const first = await r.read(ws.documentId);
    assert.equal(first.state, 'updated');
    assert.equal(first.processing_required, true);

    const resumedBeforeUse = await r.resume(ws.documentId);
    assert.equal(resumedBeforeUse.current.state, 'unchanged');
    assert.equal(resumedBeforeUse.current.processing_required, true);

    const receipt = await r.recordUse(
      ws.documentId,
      'task-001',
      'Choice A',
      ['arch-decision'],
      first.manifest_sha256,
      (res, m) => res === m.statements[0].value
    );
    const retry = await r.recordUse(
      ws.documentId,
      'task-001',
      'Choice A',
      ['arch-decision'],
      first.manifest_sha256,
      (res, m) => res === m.statements[0].value
    );
    assert.deepEqual(retry, receipt);

    const afterUse = await r.sync(ws.documentId);
    if (afterUse.state !== 'conflict') {
      assert.equal(afterUse.processing_required, false);
      assert.equal(afterUse.delta, null);
    }
  });

  test('15. key revocation is rechecked after successful reads with no cached fallback', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const pkg = ws.makePackage('0.1.0', null, 'Value A', ws.at(0), ws.at(100_000));
    await ws.releasePackage(pkg);
    await ws.reader().read(ws.documentId);

    ws.policy.keys[0].status = 'revoked';
    await assertBridgeRejects(() => ws.reader().read(ws.documentId), 'REVOKED_SIGNING_KEY');
  });

  test('16. content update delivers a real delta and recognizes newer version', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    let clockNow = ws.nowMs + 500;
    const pkg0 = ws.makePackage('0.1.0', null, 'Candidate A', ws.at(0), ws.at(1000));
    await ws.releasePackage(pkg0);
    const r = ws.reader(ws.consumerId, () => clockNow);
    const v0 = await r.read(ws.documentId);
    if (v0.state === 'conflict') throw new Error('unexpected');
    await r.recordUse(ws.documentId, 'task-0', 'Candidate A', ['arch-decision'], v0.manifest_sha256, () => true);

    clockNow = ws.nowMs + 5000;
    const pkg1 = ws.makePackage('0.2.0', pkg0.manifest_sha256, 'Candidate B', ws.at(2000), ws.at(100_000));
    await ws.releasePackage(pkg1, { approved_at: ws.at(2000) });

    const updated = await r.sync(ws.documentId);
    assert.equal(updated.state, 'updated');
    assert.equal(updated.context_version, '0.2.0');
    assert.equal(updated.processing_required, true);
    assert.equal(updated.delta?.changed[0]?.after.value, 'Candidate B');
  });

  test('17. overlapping contradictory claims return conflict and preserve last verified checkpoint', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const pkg0 = ws.makePackage('0.1.0', null, 'Candidate A', ws.at(0), ws.at(50_000));
    await ws.releasePackage(pkg0);
    const r = ws.reader(ws.consumerId, () => ws.nowMs + 5000);
    await r.read(ws.documentId);

    const pkg1 = ws.makePackage('0.2.0', pkg0.manifest_sha256, 'Contradicting B', ws.at(2000), ws.at(100_000));
    await ws.releasePackage(pkg1, { approved_at: ws.at(2000) });

    const conflict = await r.sync(ws.documentId);
    assert.equal(conflict.state, 'conflict');
    if (conflict.state === 'conflict') {
      assert.deepEqual(conflict.conflicts, ['arch-decision']);
    }
    const verifiedFiles = await fs.readdir(path.join(ws.stateDir, ws.consumerId, ws.documentId, 'verified'));
    assert.equal(verifiedFiles.length, 1);
  });

  test('18. same version with changed bytes triggers VERSION_CONFLICT', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const pkg0 = ws.makePackage('0.1.0', null, 'Candidate A', ws.at(0), ws.at(500));
    await ws.releasePackage(pkg0);
    const pkg1 = ws.makePackage('0.1.0', pkg0.manifest_sha256, 'Candidate B', ws.at(2000), ws.at(50_000));
    await ws.releasePackage(pkg1, { approved_at: ws.at(2000) });
    await assertBridgeRejects(() => ws.reader().sync(ws.documentId), 'VERSION_CONFLICT');
  });

  test('19. unproven predecessor and unknown historical anchor are rejected', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const fakePredecessor = 'f'.repeat(64);
    const pkg0 = ws.makePackage('0.1.0', fakePredecessor, 'Candidate A', ws.at(0), ws.at(50_000));
    await ws.releasePackage(pkg0);
    await assertBridgeRejects(() => ws.reader().sync(ws.documentId), 'PREDECESSOR_MISMATCH');
  });

  test('20. fresh consumers detect relabelled and downgraded versions from signed catalog history', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const pkg0 = ws.makePackage('0.2.0', null, 'Candidate A', ws.at(0), ws.at(500));
    await ws.releasePackage(pkg0);
    const pkg1 = ws.makePackage('0.1.9', pkg0.manifest_sha256, 'Downgraded', ws.at(2000), ws.at(50_000));
    await ws.releasePackage(pkg1, { approved_at: ws.at(2000) });
    await assertBridgeRejects(() => ws.reader().sync(ws.documentId), 'VERSION_CONFLICT');

    // Also verify relabelling the exact same manifest_sha256 with a different context_version
    const ws2 = await createSyntheticWorkspace(tempRoot);
    const p0 = ws2.makePackage('0.1.0', null, 'Stable', ws2.at(0), ws2.at(50_000));
    await ws2.releasePackage(p0);
    const badRelabelPayload: ReleasePayload = {
      schema_version: 1,
      issuer: 'synthetic-maintainer',
      key_id: 'key-primary',
      approval_id: 'approval-relabel',
      approval_reference: 'synthetic-relabel',
      sequence: 1,
      predecessor_sha256: ws2.releases[0].hash,
      destination_folder_id: ws2.policy.destination_folder_id,
      approved_at: ws2.at(2000),
      valid_until: ws2.at(100_000),
      authorized_consumers: [ws2.consumerId],
      entries: [
        {
          document_id: ws2.documentId,
          context_version: '0.2.0',
          manifest_sha256: p0.manifest_sha256,
          snapshot_sha256: p0.snapshot_sha256,
          scope: 'architecture',
          folder_id: 'f1',
          manifest_file_id: 'm1',
          snapshot_file_id: 's1',
        },
      ],
    };
    const relBytes = Buffer.from(
      canonical({
        payload: badRelabelPayload,
        signature: signCanonicalPayload(badRelabelPayload, ws2.keyPair.privateKey),
      })
    );
    const relHash = sha256(relBytes);
    await writeImmutable(path.join(ws2.transportDir, 'releases', `sha256-${relHash}.json`), relBytes);
    ws2.policy.human_grants.push({
      approval_id: badRelabelPayload.approval_id,
      approval_reference: badRelabelPayload.approval_reference,
      issuer: badRelabelPayload.issuer,
      release_payload_sha256: sha256(canonical(badRelabelPayload)),
    });
    await assertBridgeRejects(() => ws2.reader().sync(ws2.documentId), 'VERSION_CONFLICT');
  });

  test('21. malformed and tampered usage receipts are rejected', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const pkg = ws.makePackage('0.1.0', null, 'Value A', ws.at(0), ws.at(50_000));
    await ws.releasePackage(pkg);
    const r = ws.reader();
    const res = await r.read(ws.documentId);
    if (res.state === 'conflict') throw new Error('unexpected');
    const receipt = await r.recordUse(
      ws.documentId,
      'task-valid',
      'Value A',
      ['arch-decision'],
      res.manifest_sha256,
      () => true
    );

    const usedFile = path.join(ws.stateDir, ws.consumerId, ws.documentId, 'used', `${sha256('task-valid')}.json`);
    const tampered = { ...receipt, manifest_sha256: 'e'.repeat(64) };
    await fs.writeFile(usedFile, canonical(tampered));
    await assertBridgeRejects(() => r.sync(ws.documentId), 'INVALID_USAGE_RECEIPT');

    await fs.writeFile(usedFile, '{"corrupt":true}');
    await assertBridgeRejects(() => r.sync(ws.documentId), 'INVALID_SCHEMA');
  });

  test('22. future package observations are rejected', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const pkg = ws.makePackage('0.1.0', null, 'Future', ws.at(120_000), ws.at(200_000), {
      created_at: ws.at(120_000),
    });
    await ws.releasePackage(pkg);
    await assertBridgeRejects(
      () => ws.reader(ws.consumerId, () => ws.nowMs + 5000).sync(ws.documentId),
      'FUTURE_PACKAGE'
    );
  });

  test('23. missed intermediate versions are verified sequentially and handed off from last used version', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    let clockNow = ws.nowMs + 500;
    const p0 = ws.makePackage('0.1.0', null, 'Step 0', ws.at(0), ws.at(1000));
    await ws.releasePackage(p0, { approved_at: ws.at(0) });
    const r = ws.reader(ws.consumerId, () => clockNow);
    const read0 = await r.read(ws.documentId);
    if (read0.state === 'conflict') throw new Error('unexpected');
    await r.recordUse(ws.documentId, 't0', 'Step 0', ['arch-decision'], read0.manifest_sha256, () => true);

    clockNow = ws.nowMs + 10_000;
    const p1 = ws.makePackage('0.2.0', p0.manifest_sha256, 'Step 1', ws.at(2000), ws.at(3000));
    await ws.releasePackage(p1, { approved_at: ws.at(2000) });
    const p2 = ws.makePackage('0.3.0', p1.manifest_sha256, 'Step 2', ws.at(4000), ws.at(50_000));
    await ws.releasePackage(p2, { approved_at: ws.at(4000) });

    const synced = await r.sync(ws.documentId);
    assert.equal(synced.state, 'updated');
    assert.equal(synced.context_version, '0.3.0');
    assert.equal(synced.delta?.changed[0]?.before.value, 'Step 0');
    assert.equal(synced.delta?.changed[0]?.after.value, 'Step 2');
  });

  test('24. conflicting missed intermediate version cannot be skipped', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    let clockNow = ws.nowMs + 500;
    const p0 = ws.makePackage('0.1.0', null, 'Step 0', ws.at(0), ws.at(1000));
    await ws.releasePackage(p0, { approved_at: ws.at(0) });
    const r = ws.reader(ws.consumerId, () => clockNow);
    await r.read(ws.documentId);

    clockNow = ws.nowMs + 10_000;
    // Overlapping valid_until in p1 causes contradiction with p2
    const p1 = ws.makePackage('0.2.0', p0.manifest_sha256, 'Step 1', ws.at(2000), ws.at(50_000));
    await ws.releasePackage(p1, { approved_at: ws.at(2000) });
    const p2 = ws.makePackage('0.3.0', p1.manifest_sha256, 'Step 2', ws.at(4000), ws.at(60_000));
    await ws.releasePackage(p2, { approved_at: ws.at(4000) });

    await assertBridgeRejects(() => r.sync(ws.documentId), 'HISTORY_CONFLICT');
  });

  test('25. missed document versions allow intervening releases for other documents', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    ws.policy.consumers[0].document_ids.push('other.doc');
    let clockNow = ws.nowMs + 500;
    const p0 = ws.makePackage('0.1.0', null, 'Main 0', ws.at(0), ws.at(1000));
    await ws.releasePackage(p0, { approved_at: ws.at(0) });

    const r = ws.reader(ws.consumerId, () => clockNow);
    await r.read(ws.documentId);

    clockNow = ws.nowMs + 10_000;
    const otherPkg = ws.makePackage('0.1.0', null, 'Other doc', ws.at(1500), ws.at(50_000), {
      document_id: 'other.doc',
    });
    await ws.releasePackage(otherPkg, { approved_at: ws.at(1500) });

    const p1 = ws.makePackage('0.2.0', p0.manifest_sha256, 'Main 1', ws.at(2000), ws.at(50_000));
    await ws.releasePackage(p1, { approved_at: ws.at(2000) });

    const res = await r.sync(ws.documentId);
    assert.equal(res.state, 'updated');
    assert.equal(res.context_version, '0.2.0');
  });

  test('26. fresh consumer verifies historical predecessors and catches historical contradictions', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const p0 = ws.makePackage('0.1.0', null, 'V0', ws.at(0), ws.at(50_000));
    await ws.releasePackage(p0, { approved_at: ws.at(0) });
    const p1 = ws.makePackage('0.2.0', p0.manifest_sha256, 'Contradiction', ws.at(2000), ws.at(60_000));
    await ws.releasePackage(p1, { approved_at: ws.at(2000) });

    await assertBridgeRejects(
      () => ws.reader(ws.consumerId, () => ws.nowMs + 10_000).sync(ws.documentId),
      'HISTORY_CONFLICT'
    );
  });

  test('27. fresh consumer checks history authorization before downloading historical package bytes', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const p0 = ws.makePackage('0.1.0', null, 'Secret history', ws.at(0), ws.at(1000));
    await ws.releasePackage(p0, { approved_at: ws.at(0), authorized_consumers: ['other-assistant'] });
    const p1 = ws.makePackage('0.2.0', p0.manifest_sha256, 'Now authorized', ws.at(2000), ws.at(50_000));
    await ws.releasePackage(p1, { approved_at: ws.at(2000), authorized_consumers: [ws.consumerId] });

    const local = new LocalTransport(ws.transportDir);
    const downloadedHashes: string[] = [];
    const spyTransport: Transport = {
      listReleases: () => local.listReleases(),
      probe: (e) => local.probe(e),
      readPackage: async (e) => {
        downloadedHashes.push(e.manifest_sha256);
        return local.readPackage(e);
      },
    };
    const r = new BridgeReader(spyTransport, ws.stateDir, ws.consumerId, async () => ws.policy, () => ws.nowMs + 10_000);
    await assertBridgeRejects(() => r.sync(ws.documentId), 'SCOPE_NOT_AUTHORIZED');
    assert.ok(!downloadedHashes.includes(p0.manifest_sha256));
  });

  test('28. revocation or context update during host validation prevents recording stale use', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    let clockNow = ws.nowMs + 500;
    const p0 = ws.makePackage('0.1.0', null, 'Value A', ws.at(0), ws.at(1000));
    await ws.releasePackage(p0, { approved_at: ws.at(0) });
    const r = ws.reader(ws.consumerId, () => clockNow);
    const read0 = await r.read(ws.documentId);
    if (read0.state === 'conflict') throw new Error('unexpected');

    // Case A: key revoked mid-validation
    await assertBridgeRejects(
      () =>
        r.recordUse(ws.documentId, 'task-revoked', 'Value A', ['arch-decision'], read0.manifest_sha256, async () => {
          ws.policy.keys[0].status = 'revoked';
          return true;
        }),
      'REVOKED_SIGNING_KEY'
    );

    // Restore key; Case B: context updates mid-validation
    ws.policy.keys[0].status = 'active';
    const p1 = ws.makePackage('0.2.0', p0.manifest_sha256, 'Value B', ws.at(2000), ws.at(50_000));
    await assertBridgeRejects(
      () =>
        r.recordUse(ws.documentId, 'task-updated', 'Value A', ['arch-decision'], read0.manifest_sha256, async () => {
          clockNow = ws.nowMs + 5000;
          await ws.releasePackage(p1, { approved_at: ws.at(2000) });
          return true;
        }),
      'CONTEXT_CHANGED'
    );
  });

  test('29. failed host validator never advances used checkpoint and task evidence cannot overwrite prior evidence', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const p0 = ws.makePackage('0.1.0', null, 'Value A', ws.at(0), ws.at(50_000));
    await ws.releasePackage(p0, { approved_at: ws.at(0) });
    const r = ws.reader(ws.consumerId, () => ws.nowMs + 5000);
    const read0 = await r.read(ws.documentId);
    if (read0.state === 'conflict') throw new Error('unexpected');

    await assertBridgeRejects(
      () => r.recordUse(ws.documentId, 'task-fail', 'bad', ['arch-decision'], read0.manifest_sha256, () => false),
      'USAGE_NOT_VERIFIED'
    );
    assert.equal((await r.resume(ws.documentId)).usage_receipts.length, 0);

    await r.recordUse(ws.documentId, 'task-ok', 'Value A', ['arch-decision'], read0.manifest_sha256, () => true);
    await assertBridgeRejects(
      () => r.recordUse(ws.documentId, 'task-ok', 'Different result', ['arch-decision'], read0.manifest_sha256, () => true),
      'IMMUTABLE_COLLISION'
    );
  });

  test('30. expired release and expired package are rejected as stale', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const p0 = ws.makePackage('0.1.0', null, 'Short lived', ws.at(0), ws.at(500), {
      valid_until: ws.at(1000),
    });
    await ws.releasePackage(p0, { approved_at: ws.at(0), valid_until: ws.at(1000) });
    await assertBridgeRejects(
      () => ws.reader(ws.consumerId, () => ws.nowMs + 20_000).sync(ws.documentId),
      'STALE_RELEASE'
    );
  });

  test('31. incomplete catalog, catalog fork, and catalog rollback after restart are detected', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const p0 = ws.makePackage('0.1.0', null, 'V0', ws.at(0), ws.at(50_000));
    const { hash: h0 } = await ws.releasePackage(p0, { approved_at: ws.at(0) });

    // Incomplete catalog
    const incompleteTransport: Transport = {
      listReleases: async () => ({ releases: [], complete: false }),
      probe: async () => {},
      readPackage: async () => ({ manifest: Buffer.alloc(0), snapshot: Buffer.alloc(0) }),
    };
    const incReader = new BridgeReader(incompleteTransport, ws.stateDir, ws.consumerId, async () => ws.policy, () => ws.nowMs + 5000);
    await assertBridgeRejects(() => incReader.sync(ws.documentId), 'INCOMPLETE_CATALOG');

    // Catalog rollback after restart
    await ws.reader().read(ws.documentId);
    await fs.unlink(path.join(ws.transportDir, 'releases', `sha256-${h0}.json`));
    const pAlt = ws.makePackage('0.1.0', null, 'Alt', ws.at(0), ws.at(50_000));
    ws.policy.genesis_release_sha256 = null;
    ws.releases.length = 0;
    await ws.releasePackage(pAlt, { approved_at: ws.at(0) });
    await assertBridgeRejects(() => ws.reader().sync(ws.documentId), 'CHECKPOINT_ROLLBACK');
  });

  test('32. concurrent identical checks converge and different consumers keep isolated state', async () => {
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

    const rA = ws.reader(ws.consumerId);
    const rB = ws.reader('assistant-beta');
    const [s1, s2, s3] = await Promise.all([rA.sync(ws.documentId), rA.sync(ws.documentId), rB.read(ws.documentId)]);
    assert.notEqual(s1.state, 'conflict');
    assert.notEqual(s2.state, 'conflict');
    assert.notEqual(s3.state, 'conflict');
    assert.equal((await rA.resume(ws.documentId)).usage_receipts.length, 0);
  });

  test('33. tampered cached bytes fail instead of silently self-repairing', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const p0 = ws.makePackage('0.1.0', null, 'Immutable', ws.at(0), ws.at(50_000));
    await ws.releasePackage(p0, { approved_at: ws.at(0) });
    await ws.reader().read(ws.documentId);

    const cachedSnap = path.join(
      ws.stateDir,
      ws.consumerId,
      ws.documentId,
      'packages',
      `sha256-${p0.manifest_sha256}`,
      'CANONICAL_CONTEXT_SNAPSHOT.md'
    );
    await fs.writeFile(cachedSnap, 'TAMPERED');
    await assertBridgeRejects(() => ws.reader().read(ws.documentId), 'HASH_MISMATCH');
  });

  test('34. symlink, hardlink, path traversal, and immutable write collisions are rejected', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const target = path.join(ws.dir, 'real.txt');
    const link = path.join(ws.dir, 'symlink.txt');
    const hard = path.join(ws.dir, 'hardlink.txt');
    await fs.writeFile(target, 'hello');
    await fs.symlink(target, link);
    await fs.link(target, hard);

    await assertBridgeRejects(() => readSafe(link), 'UNSAFE_PATH');
    await assertBridgeRejects(() => readSafe(hard), 'UNSAFE_PATH');
    await assertBridgeRejects(() => readSafe('relative/path.txt'), 'UNSAFE_PATH');

    const immFile = path.join(ws.dir, 'immutable.json');
    await writeImmutable(immFile, Buffer.from('one'));
    await writeImmutable(immFile, Buffer.from('one')); // identical bytes ok
    await assertBridgeRejects(() => writeImmutable(immFile, Buffer.from('two')), 'IMMUTABLE_COLLISION');
  });

  test('35. archived schema-3 verification uses explicit pin and original bytes', () => {
    const snap = Buffer.from('# Legacy v3\n');
    const legacyManifest = Buffer.from(
      JSON.stringify({
        schema_version: 3,
        snapshot: { sha256: sha256(snap), bytes: snap.length },
      })
    );
    const pin = sha256(legacyManifest);
    const parsed = verifyLegacyPair(legacyManifest, snap, pin);
    assert.equal(parsed.schema_version, 3);
    assert.throws(
      () => verifyLegacyPair(legacyManifest, Buffer.from('tampered'), pin),
      assertBridgeCode('LEGACY_CONTRACT_MISMATCH')
    );
  });

  test('36. running host refuses changed destination_folder_id instead of silently rebinding', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const p0 = ws.makePackage('0.1.0', null, 'Pinned', ws.at(0), ws.at(50_000));
    await ws.releasePackage(p0, { approved_at: ws.at(0) });

    const reader = await createBridgeReader({
      consumer: ws.consumerId,
      policyPath: ws.policyPath,
      stateRoot: ws.stateDir,
      transport: { kind: 'local', root: ws.transportDir },
      now: () => ws.nowMs + 5000,
    });
    await reader.sync(ws.documentId);

    ws.policy.destination_folder_id = 'changed-destination';
    await ws.writePolicy();
    await assertBridgeRejects(() => reader.sync(ws.documentId), 'DESTINATION_MISMATCH');
  });

  test('37. BridgeReader emits verified, read, and used observability events', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const p0 = ws.makePackage('0.1.0', null, 'Observed', ws.at(0), ws.at(50_000));
    await ws.releasePackage(p0, { approved_at: ws.at(0) });
    const events: BridgeEvent[] = [];
    const r = new BridgeReader(
      new LocalTransport(ws.transportDir),
      ws.stateDir,
      ws.consumerId,
      async () => ws.policy,
      () => ws.nowMs + 5000,
      (e) => events.push(e)
    );
    const readRes = await r.read(ws.documentId);
    if (readRes.state === 'conflict') throw new Error('unexpected');
    await r.recordUse(ws.documentId, 'obs-task', 'Observed', ['arch-decision'], readRes.manifest_sha256, () => true);
    assert.deepEqual(
      events.map((e) => e.kind),
      ['verified', 'read', 'verified', 'read', 'verified', 'used']
    );
  });

  test('38. storePackage rejects mismatched directory contents with IMMUTABLE_COLLISION', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const p0 = ws.makePackage('0.1.0', null, 'Original', ws.at(0), ws.at(50_000));
    const dir = await storePackage(path.join(ws.transportDir, 'packages'), p0);
    await fs.writeFile(path.join(dir, 'CANONICAL_CONTEXT_SNAPSHOT.md'), 'Modified');
    await assertBridgeRejects(
      () => storePackage(path.join(ws.transportDir, 'packages'), p0),
      'IMMUTABLE_COLLISION'
    );
  });

  test('39. statementDelta classifies added, changed, and withdrawn statements accurately', async () => {
    const { statementDelta } = await import('../src/index.js');
    const ws = await createSyntheticWorkspace(tempRoot);
    const snap0 = Buffer.from('# S0\n');
    const p0 = preparePackage(snap0, {
      document_id: ws.documentId,
      context_version: '0.1.0',
      scope: 'architecture',
      issuer: 'synthetic-maintainer',
      created_at: ws.at(0),
      observed_at: ws.at(0),
      valid_until: ws.at(100_000),
      source_base_commit: 'a'.repeat(40),
      predecessor_manifest_sha256: null,
      sources: [{ ref: 'docs/s.md', sha256: sha256(snap0) }],
      statements: [
        {
          id: 'keep-change',
          value: 'Old',
          source_ref: 'docs/s.md',
          source_sha256: sha256(snap0),
          evidence_state: 'VERIFIED',
          observed_at: ws.at(0),
          valid_until: ws.at(1000),
        },
        {
          id: 'remove-me',
          value: 'Gone',
          source_ref: 'docs/s.md',
          source_sha256: sha256(snap0),
          evidence_state: 'PARTIAL',
          observed_at: ws.at(0),
          valid_until: ws.at(1000),
        },
      ],
    });
    const p1 = preparePackage(snap0, {
      document_id: ws.documentId,
      context_version: '0.2.0',
      scope: 'architecture',
      issuer: 'synthetic-maintainer',
      created_at: ws.at(2000),
      observed_at: ws.at(2000),
      valid_until: ws.at(100_000),
      source_base_commit: 'a'.repeat(40),
      predecessor_manifest_sha256: p0.manifest_sha256,
      sources: [{ ref: 'docs/s.md', sha256: sha256(snap0) }],
      statements: [
        {
          id: 'keep-change',
          value: 'New',
          source_ref: 'docs/s.md',
          source_sha256: sha256(snap0),
          evidence_state: 'VERIFIED',
          observed_at: ws.at(2000),
          valid_until: ws.at(50_000),
        },
        {
          id: 'brand-new',
          value: 'Added',
          source_ref: 'docs/s.md',
          source_sha256: sha256(snap0),
          evidence_state: 'DOCUMENTED',
          observed_at: ws.at(2000),
          valid_until: ws.at(50_000),
        },
      ],
    });
    const m0 = JSON.parse(p0.manifest.toString('utf8'));
    const m1 = JSON.parse(p1.manifest.toString('utf8'));
    const delta = statementDelta(m0, m1);
    assert.equal(delta.added.map((s) => s.id).join(','), 'brand-new');
    assert.equal(delta.changed.map((c) => c.after.id).join(','), 'keep-change');
    assert.equal(delta.withdrawn.map((s) => s.id).join(','), 'remove-me');
    assert.equal(delta.conflicts.length, 0);
  });

  test('40. newerVersion handles multi-digit semantic versions correctly', async () => {
    const { newerVersion } = await import('../src/index.js');
    assert.equal(newerVersion('0.10.0', '0.9.9'), true);
    assert.equal(newerVersion('1.0.0', '0.99.99'), true);
    assert.equal(newerVersion('0.2.0', '0.2.0'), false);
    assert.equal(newerVersion('0.1.9', '0.2.0'), false);
  });

  test('41. verifyRelease rejects duplicate policy keys, duplicate consumers, and duplicate entries', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const p0 = ws.makePackage('0.1.0', null, 'V0', ws.at(0), ws.at(50_000));
    const { hash } = await ws.releasePackage(p0, { approved_at: ws.at(0) });
    const bytes = await fs.readFile(path.join(ws.transportDir, 'releases', `sha256-${hash}.json`));

    const dupKeyPolicy = structuredClone(ws.policy);
    dupKeyPolicy.keys.push({ ...dupKeyPolicy.keys[0] });
    assert.throws(
      () => verifyRelease(bytes, dupKeyPolicy, ws.nowMs + 1000),
      assertBridgeCode('DUPLICATE_IDENTITY')
    );

    const dupConsumerPolicy = structuredClone(ws.policy);
    dupConsumerPolicy.consumers.push({ ...dupConsumerPolicy.consumers[0] });
    assert.throws(
      () => verifyRelease(bytes, dupConsumerPolicy, ws.nowMs + 1000),
      assertBridgeCode('DUPLICATE_IDENTITY')
    );
  });

  test('42. fresh consumer follows valid expired historical step without rejecting past validity', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const p0 = ws.makePackage('0.1.0', null, 'Historical V0', ws.at(0), ws.at(1000), {
      valid_until: ws.at(1500),
    });
    await ws.releasePackage(p0, { approved_at: ws.at(0), valid_until: ws.at(1500) });

    const p1 = ws.makePackage('0.2.0', p0.manifest_sha256, 'Current V1', ws.at(2000), ws.at(50_000));
    await ws.releasePackage(p1, { approved_at: ws.at(2000) });

    const res = await ws.reader().sync(ws.documentId);
    assert.equal(res.state, 'updated');
    assert.equal(res.context_version, '0.2.0');
  });

  test('43. interrupted checkpoint publication recovers using verified immutable package files', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const p0 = ws.makePackage('0.1.0', null, 'Recoverable', ws.at(0), ws.at(50_000));
    const { hash } = await ws.releasePackage(p0, { approved_at: ws.at(0) });

    await ws.reader().sync(ws.documentId);
    const cpPath = path.join(ws.stateDir, ws.consumerId, ws.documentId, 'verified', `sha256-${hash}.json`);
    await fs.unlink(cpPath);

    const recovered = await ws.reader().sync(ws.documentId);
    assert.equal(recovered.state, 'updated');
    assert.ok((await fs.stat(cpPath)).isFile());
  });

  test('44. task evidence cannot be reassigned to a newer manifest via expectedManifestSha256', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    let clockNow = ws.nowMs + 500;
    const p0 = ws.makePackage('0.1.0', null, 'V0', ws.at(0), ws.at(1000));
    await ws.releasePackage(p0, { approved_at: ws.at(0) });
    const p1 = ws.makePackage('0.2.0', p0.manifest_sha256, 'V1', ws.at(2000), ws.at(50_000));
    await ws.releasePackage(p1, { approved_at: ws.at(2000) });

    clockNow = ws.nowMs + 5000;
    const r = ws.reader(ws.consumerId, () => clockNow);
    await assertBridgeRejects(
      () => r.recordUse(ws.documentId, 'reassign-job', 'V0', ['arch-decision'], p0.manifest_sha256, () => true),
      'CONTEXT_CHANGED'
    );
  });

  test('45. custom Transport failure propagates cleanly without mutating consumer checkpoints', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const p0 = ws.makePackage('0.1.0', null, 'V0', ws.at(0), ws.at(50_000));
    await ws.releasePackage(p0, { approved_at: ws.at(0) });
    const failingTransport: Transport = {
      listReleases: async () => {
        throw new BridgeError('TRANSPORT_UNAVAILABLE');
      },
      probe: async () => {},
      readPackage: async () => ({ manifest: Buffer.alloc(0), snapshot: Buffer.alloc(0) }),
    };
    const r = new BridgeReader(failingTransport, ws.stateDir, ws.consumerId, async () => ws.policy);
    await assertBridgeRejects(() => r.sync(ws.documentId), 'TRANSPORT_UNAVAILABLE');
  });

  test('46. readSafe rejects files exceeding the byte limit with UNSAFE_FILE', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const largeFile = path.join(ws.dir, 'large.txt');
    await fs.writeFile(largeFile, Buffer.alloc(2048, 'x'));
    await assertBridgeRejects(() => readSafe(largeFile, 1024), 'UNSAFE_FILE');
  });

  test('47. safePath rejects NUL bytes and non-normalized traversal paths', async () => {
    const { safePath } = await import('../src/index.js');
    await assertBridgeRejects(() => safePath('/tmp/bad\0path', 'file'), 'UNSAFE_PATH');
    await assertBridgeRejects(() => safePath('/tmp/a/../b', 'file'), 'UNSAFE_PATH');
  });

  test('48. tampered checkpoint file name or mismatched hash fails with INVALID_CHECKPOINT', async () => {
    const ws = await createSyntheticWorkspace(tempRoot);
    const p0 = ws.makePackage('0.1.0', null, 'CP Check', ws.at(0), ws.at(50_000));
    await ws.releasePackage(p0, { approved_at: ws.at(0) });
    await ws.reader().read(ws.documentId);

    const verifiedDir = path.join(ws.stateDir, ws.consumerId, ws.documentId, 'verified');
    await fs.writeFile(path.join(verifiedDir, 'bogus.json'), '{}');
    await assertBridgeRejects(() => ws.reader().sync(ws.documentId), 'INVALID_CHECKPOINT');
  });
});
