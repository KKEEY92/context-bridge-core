import fs from 'node:fs/promises';
import path from 'node:path';
import { evaluateContextAccess, type ContextItem } from '../governance/policyGate.js';
import { canonical, sha256 } from './crypto.js';
import { reject } from './errors.js';
import { ensureDirectory, readSafe, writeImmutable } from './fsSafe.js';
import { newerVersion, statementDelta, storePackage, verifyPackage, verifyRelease, type StatementDelta } from './package.js';
import {
  checkpointSchema,
  idSchema,
  hashSchema,
  parsePolicy,
  parseSchema,
  usageSchema,
  type BridgeEvent,
  type Checkpoint,
  type Entry,
  type Manifest,
  type Policy,
  type Statement,
  type UsageReceipt,
} from './schemas.js';
import type { Transport } from './transport.js';

const unique = (values: string[]): void => {
  if (new Set(values).size !== values.length) reject('DUPLICATE_IDENTITY');
};

const clock = (value: string): number => {
  const n = Date.parse(value);
  return Number.isFinite(n) ? n : reject('INVALID_TIME');
};

export type SyncResult =
  | {
      state: 'conflict';
      release_sha256: string;
      manifest_sha256: string;
      conflicts: string[];
    }
  | {
      state: 'unchanged' | 'updated';
      sequence: number;
      release_sha256: string;
      manifest_sha256: string;
      snapshot_sha256: string;
      context_version: string;
      processing_required: boolean;
      used_manifest_sha256: string | null;
      unstructured_review_required: boolean;
      delta: StatementDelta | null;
      policy_gate: {
        decision: 'ALLOW';
        redacted_items: number;
      };
    };

export type ReadResult =
  | Extract<SyncResult, { state: 'conflict' }>
  | (Extract<SyncResult, { state: 'unchanged' | 'updated' }> & {
      manifest: Manifest;
      snapshot: string;
    });

/**
 * Fail-closed consumer client that verifies signed release chains, detects rollbacks/forks,
 * checks transport permissions, tracks checkpoints, and records host-validated usage receipts.
 */
export class BridgeReader {
  constructor(
    readonly transport: Transport,
    readonly stateRoot: string,
    readonly consumer: string,
    readonly policyProvider: () => Promise<Policy>,
    readonly now: () => number = Date.now,
    readonly observe?: (event: BridgeEvent) => void
  ) {
    parseSchema(idSchema, consumer);
  }

  private emit(
    kind: BridgeEvent['kind'],
    document: string,
    cp: Pick<Checkpoint, 'context_version' | 'manifest_sha256' | 'release_sha256'>,
    extra: Partial<BridgeEvent> = {}
  ): void {
    this.observe?.({
      kind,
      consumer_id: this.consumer,
      document_id: document,
      context_version: cp.context_version,
      manifest_sha256: cp.manifest_sha256,
      release_sha256: cp.release_sha256,
      occurred_at: new Date(this.now()).toISOString(),
      ...extra,
    });
  }

  private async directories(document: string): Promise<string> {
    parseSchema(idSchema, document);
    await ensureDirectory(this.stateRoot);
    const consumerDir = path.join(this.stateRoot, this.consumer);
    await ensureDirectory(consumerDir);
    const docDir = path.join(consumerDir, document);
    await ensureDirectory(docDir);
    for (const sub of ['verified', 'used', 'packages']) {
      await ensureDirectory(path.join(docDir, sub));
    }
    return docDir;
  }

  private async checkpoints(dir: string): Promise<Checkpoint[]> {
    const result: Checkpoint[] = [];
    for (const name of await fs.readdir(dir)) {
      if (!/^sha256-[a-f0-9]{64}\.json$/.test(name)) reject('INVALID_CHECKPOINT');
      const cp = parseSchema(
        checkpointSchema,
        JSON.parse((await readSafe(path.join(dir, name))).toString())
      );
      if (name !== `sha256-${cp.release_sha256}.json`) reject('INVALID_CHECKPOINT');
      result.push(cp);
    }
    return result.sort((a, b) => a.sequence - b.sequence);
  }

  private async usage(dir: string, document: string): Promise<UsageReceipt[]> {
    const receipts: UsageReceipt[] = [];
    for (const file of (await fs.readdir(path.join(dir, 'used'))).sort()) {
      if (!/^[a-f0-9]{64}\.json$/.test(file)) reject('INVALID_USAGE_RECEIPT');
      const receipt = parseSchema(
        usageSchema,
        JSON.parse((await readSafe(path.join(dir, 'used', file))).toString())
      );
      if (
        receipt.consumer_id !== this.consumer ||
        receipt.document_id !== document ||
        file !== `${sha256(receipt.task_id)}.json`
      ) {
        reject('INVALID_USAGE_RECEIPT');
      }
      unique(receipt.used_statement_ids);
      receipts.push(receipt);
    }
    return receipts.sort((a, b) => a.sequence - b.sequence || a.verified_at.localeCompare(b.verified_at));
  }

  async sync(document: string): Promise<SyncResult> {
    const policy = parsePolicy(await this.policyProvider());
    const now = this.now();
    const consumer = policy.consumers.find((c) => c.consumer_id === this.consumer);
    if (!consumer?.enabled || !consumer.document_ids.includes(document)) {
      reject('CONSUMER_NOT_AUTHORIZED');
    }

    const listed = await this.transport.listReleases();
    if (!listed.complete) reject('INCOMPLETE_CATALOG');

    const releases = listed.releases
      .map((item) => {
        if (sha256(item.bytes) !== item.sha256) reject('RELEASE_HASH_MISMATCH');
        return { hash: item.sha256, release: verifyRelease(item.bytes, policy, now) };
      })
      .sort((a, b) => a.release.payload.sequence - b.release.payload.sequence);

    unique(releases.map((r) => r.hash));
    if (!releases.length || !policy.genesis_release_sha256) reject('TRUST_ANCHOR_MISSING');
    if (new Set(releases.map((r) => r.release.payload.sequence)).size !== releases.length) {
      reject('CATALOG_CONFLICT');
    }
    if (releases[0].hash !== policy.genesis_release_sha256) reject('GENESIS_MISMATCH');
    for (let i = 0; i < releases.length; i++) {
      const p = releases[i].release.payload;
      if (p.sequence !== i || p.predecessor_sha256 !== (i ? releases[i - 1].hash : null)) {
        reject('CATALOG_CONFLICT');
      }
    }

    const head = releases.at(-1)!;
    const payload = head.release.payload;
    if (!payload.authorized_consumers.includes(this.consumer)) reject('CONSUMER_NOT_AUTHORIZED');
    if (clock(payload.valid_until) <= now) reject('STALE_RELEASE');

    const entry = payload.entries.find((e) => e.document_id === document);
    if (!entry || !consumer.scopes.includes(entry.scope)) reject('SCOPE_NOT_AUTHORIZED');

    // Detect relabelled or downgraded document versions across the signed release chain.
    const lineage: Entry[] = [];
    for (const r of releases) {
      const e = r.release.payload.entries.find((item) => item.document_id === document);
      if (!e) continue;
      const last = lineage.at(-1);
      if (last?.manifest_sha256 === e.manifest_sha256) {
        if (
          last.context_version !== e.context_version ||
          last.snapshot_sha256 !== e.snapshot_sha256 ||
          last.scope !== e.scope
        ) {
          reject('VERSION_CONFLICT');
        }
      } else {
        if (last && !newerVersion(e.context_version, last.context_version)) {
          reject('VERSION_CONFLICT');
        }
        lineage.push(e);
      }
    }

    // Always probe transport permissions even when bytes are already cached locally.
    await this.transport.probe(entry);

    const dir = await this.directories(document);
    const checkpoints = await this.checkpoints(path.join(dir, 'verified'));
    const prior = checkpoints.at(-1) ?? null;

    if (
      checkpoints.some(
        (cp) =>
          !releases.some(
            (r) =>
              r.hash === cp.release_sha256 &&
              r.release.payload.sequence === cp.sequence &&
              r.release.payload.entries.some(
                (e) =>
                  e.document_id === document &&
                  e.manifest_sha256 === cp.manifest_sha256 &&
                  e.snapshot_sha256 === cp.snapshot_sha256 &&
                  e.context_version === cp.context_version
              )
          )
      )
    ) {
      reject('CHECKPOINT_ROLLBACK');
    }

    const cache = path.join(dir, 'packages', `sha256-${entry.manifest_sha256}`);
    const pair = checkpoints.some((cp) => cp.manifest_sha256 === entry.manifest_sha256)
      ? {
          manifest: await readSafe(path.join(cache, 'manifest.json')),
          snapshot: await readSafe(path.join(cache, 'CANONICAL_CONTEXT_SNAPSHOT.md')),
        }
      : await this.transport.readPackage(entry);

    const manifest = verifyPackage(pair.manifest, pair.snapshot, entry);
    if (
      manifest.document_id !== document ||
      manifest.context_version !== entry.context_version ||
      manifest.scope !== entry.scope ||
      manifest.issuer !== payload.issuer
    ) {
      reject('ENTRY_MISMATCH');
    }
    if (clock(manifest.created_at) > now || clock(manifest.observed_at) > now) {
      reject('FUTURE_PACKAGE');
    }
    if (
      clock(manifest.valid_until) <= now ||
      manifest.statements.some((s) => s.valid_until !== null && clock(s.valid_until) <= now)
    ) {
      reject('STALE_PACKAGE');
    }

    // Enforce privacy & permission gate on head package before exposing any state or delta.
    const sanitizedHead = this.evaluateAndSanitizePackage(
      manifest,
      pair.snapshot.toString('utf8'),
      consumer.scopes
    );

    const signedPredecessor = lineage.length > 1 ? lineage.at(-2)!.manifest_sha256 : null;
    if (
      signedPredecessor !== null
        ? manifest.predecessor_manifest_sha256 !== signedPredecessor
        : manifest.predecessor_manifest_sha256 !== null &&
          !policy.legacy_manifest_sha256.includes(manifest.predecessor_manifest_sha256)
    ) {
      reject('PREDECESSOR_MISMATCH');
    }

    // Fresh consumer: verify every historical step in the document's lineage before trusting head.
    if (!prior && lineage.length > 1) {
      let previousStep: Manifest | null = null;
      for (const e of lineage) {
        const release = releases.find((r) => r.release.payload.entries.includes(e))!.release.payload;
        if (!release.authorized_consumers.includes(this.consumer) || !consumer.scopes.includes(e.scope)) {
          reject('SCOPE_NOT_AUTHORIZED');
        }
        const p = e.manifest_sha256 === entry.manifest_sha256 ? pair : await this.transport.readPackage(e);
        const m = verifyPackage(p.manifest, p.snapshot, e);
        if (
          m.document_id !== document ||
          m.scope !== e.scope ||
          m.context_version !== e.context_version ||
          m.issuer !== release.issuer
        ) {
          reject('ENTRY_MISMATCH');
        }
        if (clock(m.created_at) > now || clock(m.observed_at) > now) reject('FUTURE_PACKAGE');
        if (previousStep) {
          if (m.predecessor_manifest_sha256 !== sha256(canonical(previousStep))) {
            reject('PREDECESSOR_MISMATCH');
          }
          if (clock(m.observed_at) <= clock(previousStep.observed_at)) reject('VERSION_CONFLICT');
          if (statementDelta(previousStep, m).conflicts.length) reject('HISTORY_CONFLICT');
        } else if (
          m.predecessor_manifest_sha256 !== null &&
          !policy.legacy_manifest_sha256.includes(m.predecessor_manifest_sha256)
        ) {
          reject('PREDECESSOR_MISMATCH');
        }
        previousStep = m;
      }
    }

    let previous: Manifest | null = null;
    if (prior && prior.manifest_sha256 !== entry.manifest_sha256) {
      const oldDir = path.join(dir, 'packages', `sha256-${prior.manifest_sha256}`);
      previous = verifyPackage(
        await readSafe(path.join(oldDir, 'manifest.json')),
        await readSafe(path.join(oldDir, 'CANONICAL_CONTEXT_SNAPSHOT.md')),
        prior
      );
      if (manifest.predecessor_manifest_sha256 !== prior.manifest_sha256) {
        const between = releases.filter((r) => r.release.payload.sequence > prior.sequence);
        let expected = prior.manifest_sha256;
        let previousStep = previous;
        for (const r of between) {
          const e = r.release.payload.entries.find((item) => item.document_id === document);
          if (!e) continue;
          if (e.manifest_sha256 === expected) continue;
          if (!r.release.payload.authorized_consumers.includes(this.consumer) || !consumer.scopes.includes(e.scope)) {
            reject('SCOPE_NOT_AUTHORIZED');
          }
          const p = e.manifest_sha256 === entry.manifest_sha256 ? pair : await this.transport.readPackage(e);
          const m = verifyPackage(p.manifest, p.snapshot, e);
          if (
            m.document_id !== document ||
            m.scope !== e.scope ||
            m.context_version !== e.context_version ||
            m.issuer !== r.release.payload.issuer
          ) {
            reject('ENTRY_MISMATCH');
          }
          if (clock(m.created_at) > now || clock(m.observed_at) > now) reject('FUTURE_PACKAGE');
          if (m.predecessor_manifest_sha256 !== expected) reject('PREDECESSOR_MISMATCH');
          if (
            !newerVersion(m.context_version, previousStep.context_version) ||
            clock(m.observed_at) <= clock(previousStep.observed_at)
          ) {
            reject('VERSION_CONFLICT');
          }
          if (statementDelta(previousStep, m).conflicts.length) reject('HISTORY_CONFLICT');
          expected = e.manifest_sha256;
          previousStep = m;
        }
      }
      if (
        !newerVersion(manifest.context_version, prior.context_version) ||
        clock(manifest.observed_at) <= clock(previous.observed_at)
      ) {
        reject('VERSION_CONFLICT');
      }
    }

    const delta = statementDelta(previous, manifest);
    if (delta.conflicts.length) {
      return {
        state: 'conflict' as const,
        release_sha256: head.hash,
        manifest_sha256: entry.manifest_sha256,
        conflicts: delta.conflicts,
      };
    }

    await storePackage(path.join(dir, 'packages'), {
      ...pair,
      manifest_sha256: entry.manifest_sha256,
      snapshot_sha256: entry.snapshot_sha256,
    });
    const cp: Checkpoint = {
      sequence: payload.sequence,
      release_sha256: head.hash,
      manifest_sha256: entry.manifest_sha256,
      snapshot_sha256: entry.snapshot_sha256,
      context_version: entry.context_version,
    };
    await writeImmutable(path.join(dir, 'verified', `sha256-${head.hash}.json`), Buffer.from(canonical(cp)));

    const used = await this.usage(dir, document);
    for (const receipt of used) {
      if (
        !checkpoints
          .concat(cp)
          .some(
            (c) =>
              c.sequence === receipt.sequence &&
              c.release_sha256 === receipt.release_sha256 &&
              c.manifest_sha256 === receipt.manifest_sha256 &&
              c.context_version === receipt.context_version
          )
      ) {
        reject('INVALID_USAGE_RECEIPT');
      }
    }

    const lastUsed = used.at(-1) ?? null;
    const processingRequired = lastUsed?.manifest_sha256 !== entry.manifest_sha256;
    let usedManifest: Manifest | null = null;
    let sanitizedUsedManifest: Manifest | null = null;
    if (processingRequired && lastUsed) {
      const beforeDir = path.join(dir, 'packages', `sha256-${lastUsed.manifest_sha256}`);
      const cachedManifest = await readSafe(path.join(beforeDir, 'manifest.json'));
      const cachedSnapshot = await readSafe(path.join(beforeDir, 'CANONICAL_CONTEXT_SNAPSHOT.md'));
      const pinned = checkpoints.find((c) => c.manifest_sha256 === lastUsed.manifest_sha256)!;
      usedManifest = verifyPackage(cachedManifest, cachedSnapshot, pinned);
      sanitizedUsedManifest = this.evaluateAndSanitizePackage(
        usedManifest,
        cachedSnapshot.toString('utf8'),
        consumer.scopes
      ).manifest;
    }

    const sanitizedDelta = processingRequired
      ? this.sanitizeDelta(
          statementDelta(usedManifest, manifest),
          sanitizedUsedManifest,
          sanitizedHead.manifest
        )
      : null;

    this.emit('verified', document, cp);
    return {
      state: prior?.manifest_sha256 === entry.manifest_sha256 ? ('unchanged' as const) : ('updated' as const),
      ...cp,
      processing_required: processingRequired,
      used_manifest_sha256: lastUsed?.manifest_sha256 ?? null,
      unstructured_review_required:
        processingRequired &&
        usedManifest !== null &&
        usedManifest.snapshot.sha256 !== manifest.snapshot.sha256,
      delta: sanitizedDelta,
      policy_gate: sanitizedHead.policy_gate,
    };
  }

  private evaluateAndSanitizePackage(
    manifest: Manifest,
    snapshotText: string,
    allowedScopes: readonly string[]
  ): {
    manifest: Manifest;
    snapshot: string;
    policy_gate: { decision: 'ALLOW'; redacted_items: number };
  } {
    const items: ContextItem[] = [
      {
        id: `${manifest.document_id}:snapshot`,
        scope: manifest.scope,
        sensitivity: manifest.sensitivity ?? 'public',
        sourceRef: manifest.snapshot.file,
        content: snapshotText,
        explicitApproval: manifest.explicit_approval,
      },
      ...manifest.statements.map((s) => ({
        id: s.id,
        scope: manifest.scope,
        sensitivity: s.sensitivity ?? manifest.sensitivity ?? 'public',
        sourceRef: s.source_ref,
        content: s.value,
        explicitApproval: s.explicit_approval ?? manifest.explicit_approval,
      })),
    ];

    const gate = evaluateContextAccess(items, {
      assistantId: this.consumer,
      allowedScopes,
    });
    if (!gate.allowed) {
      reject('POLICY_ACCESS_DENIED', gate.reason);
    }

    const sanitizedManifest: Manifest = {
      ...manifest,
      statements: manifest.statements.map((s, idx) => ({
        ...s,
        value: gate.sanitizedItems[idx + 1].content,
      })),
    };

    return {
      manifest: sanitizedManifest,
      snapshot: gate.sanitizedItems[0].content,
      policy_gate: {
        decision: 'ALLOW',
        redacted_items: gate.sanitizedItems.filter((item) => item.redacted).length,
      },
    };
  }

  private sanitizeDelta(
    rawDelta: StatementDelta,
    sanitizedBefore: Manifest | null,
    sanitizedAfter: Manifest
  ): StatementDelta {
    const beforeMap = new Map((sanitizedBefore?.statements ?? []).map((s) => [s.id, s]));
    const afterMap = new Map(sanitizedAfter.statements.map((s) => [s.id, s]));
    return {
      added: rawDelta.added.map((s) => afterMap.get(s.id) ?? s),
      changed: rawDelta.changed.map((c) => ({
        before: beforeMap.get(c.before.id) ?? c.before,
        after: afterMap.get(c.after.id) ?? c.after,
      })),
      withdrawn: rawDelta.withdrawn.map((s) => beforeMap.get(s.id) ?? s),
      conflicts: rawDelta.conflicts,
    };
  }

  async read(document: string): Promise<ReadResult> {
    const result = await this.sync(document);
    if (result.state === 'conflict') return result;
    const dir = await this.directories(document);
    const pkgDir = path.join(dir, 'packages', `sha256-${result.manifest_sha256}`);
    const manifestBytes = await readSafe(path.join(pkgDir, 'manifest.json'));
    const snapshotBytes = await readSafe(path.join(pkgDir, 'CANONICAL_CONTEXT_SNAPSHOT.md'));
    const manifest = verifyPackage(manifestBytes, snapshotBytes, result);

    const policy = parsePolicy(await this.policyProvider());
    const consumer = policy.consumers.find((c) => c.consumer_id === this.consumer);
    if (!consumer?.enabled || !consumer.document_ids.includes(document)) {
      reject('CONSUMER_NOT_AUTHORIZED');
    }

    const sanitized = this.evaluateAndSanitizePackage(
      manifest,
      snapshotBytes.toString('utf8'),
      consumer.scopes
    );

    this.emit('read', document, result);
    return {
      ...result,
      manifest: sanitized.manifest,
      snapshot: sanitized.snapshot,
      policy_gate: sanitized.policy_gate,
    };
  }

  async recordUse(
    document: string,
    taskId: string,
    result: string,
    statementIds: string[],
    expectedManifestSha256: string,
    validate: (result: string, manifest: Manifest) => boolean | Promise<boolean>
  ): Promise<UsageReceipt> {
    parseSchema(idSchema, taskId);
    const context = await this.read(document);
    if (context.state === 'conflict') return reject('CONTEXT_CONFLICT');
    if (parseSchema(hashSchema, expectedManifestSha256) !== context.manifest_sha256) {
      return reject('CONTEXT_CHANGED');
    }
    if (
      !statementIds.length ||
      statementIds.some((i) => !context.manifest.statements.some((s) => s.id === i)) ||
      !(await validate(result, context.manifest))
    ) {
      reject('USAGE_NOT_VERIFIED');
    }

    // Re-verify trust, policy permissions, and current context identity after host validation.
    const current = await this.sync(document);
    if (current.state === 'conflict') return reject('CONTEXT_CONFLICT');
    if (current.manifest_sha256 !== expectedManifestSha256) return reject('CONTEXT_CHANGED');

    const receipt: UsageReceipt = {
      schema_version: 1,
      consumer_id: this.consumer,
      document_id: document,
      task_id: taskId,
      sequence: context.sequence,
      release_sha256: context.release_sha256,
      manifest_sha256: context.manifest_sha256,
      context_version: context.context_version,
      result_sha256: sha256(result),
      used_statement_ids: statementIds,
      verified_at: new Date(this.now()).toISOString(),
      evidence: 'host_validated_local',
    };
    const dir = await this.directories(document);
    unique(statementIds);
    const existing = (await this.usage(dir, document)).find((r) => r.task_id === taskId);
    if (existing) {
      const { verified_at: _oldTime, ...oldCore } = existing;
      const { verified_at: _newTime, ...nextCore } = receipt;
      if (canonical(oldCore) !== canonical(nextCore)) return reject('IMMUTABLE_COLLISION');
      return existing;
    }
    await writeImmutable(path.join(dir, 'used', `${sha256(taskId)}.json`), Buffer.from(canonical(receipt)));
    this.emit('used', document, context, {
      receipt_id: sha256(taskId),
      result_sha256: receipt.result_sha256,
      statement_ids: statementIds,
    });
    return receipt;
  }

  async resume(document: string): Promise<{
    current: SyncResult;
    usage_receipts: UsageReceipt[];
    automatic_resume: boolean;
  }> {
    const current = await this.sync(document);
    const dir = await this.directories(document);
    const used = await this.usage(dir, document);
    return {
      current,
      usage_receipts: used,
      automatic_resume: current.state !== 'conflict',
    };
  }
}
