import fs from 'node:fs/promises';
import path from 'node:path';
import { canonical, keyFingerprint, sha256, verifyCanonicalSignature } from './crypto.js';
import { reject } from './errors.js';
import { ensureDirectory, readSafe, safePath } from './fsSafe.js';
import {
  manifestSchema,
  parseSchema,
  releaseSchema,
  type Entry,
  type Manifest,
  type Policy,
  type Release,
  type Statement,
} from './schemas.js';

export type Package = {
  manifest: Buffer;
  snapshot: Buffer;
  manifest_sha256: string;
  snapshot_sha256: string;
};

export type StatementDelta = {
  added: Statement[];
  changed: { before: Statement; after: Statement }[];
  withdrawn: Statement[];
  conflicts: string[];
};

const unique = (values: string[]): void => {
  if (new Set(values).size !== values.length) reject('DUPLICATE_IDENTITY');
};

const clock = (value: string): number => {
  const n = Date.parse(value);
  return Number.isFinite(n) ? n : reject('INVALID_TIME');
};

/**
 * Returns true strictly when semantic version `next` is greater than `previous`.
 */
export function newerVersion(next: string, previous: string): boolean {
  const a = next.split('.').map(Number);
  const b = previous.split('.').map(Number);
  const index = a.findIndex((v, idx) => v !== b[idx]);
  return index >= 0 && a[index] > b[index];
}

/**
 * Validates internal consistency of manifest statements, sources, and validity windows.
 */
export function validateManifest(m: Manifest): void {
  unique(m.statements.map((s) => s.id));
  unique(m.sources.map((s) => s.ref));
  if (clock(m.valid_until) <= clock(m.observed_at) || clock(m.created_at) < clock(m.observed_at)) {
    reject('INVALID_VALIDITY');
  }
  for (const s of m.statements) {
    if (!m.sources.some((r) => r.ref === s.source_ref && r.sha256 === s.source_sha256)) {
      reject('SOURCE_PROVENANCE_MISMATCH');
    }
    if (
      clock(s.observed_at) > clock(m.created_at) ||
      (s.valid_until !== null && clock(s.valid_until) <= clock(s.observed_at))
    ) {
      reject('INVALID_VALIDITY');
    }
  }
}

/**
 * Builds a canonical manifest and binds it cryptographically to a UTF-8 snapshot buffer.
 */
export function preparePackage(
  snapshot: Buffer,
  input: Omit<Manifest, 'schema_version' | 'context_type' | 'snapshot' | 'approval'>
): Package {
  if (!snapshot.length || !Buffer.from(snapshot.toString('utf8')).equals(snapshot) || snapshot.includes(0)) {
    reject('INVALID_UTF8');
  }
  const m = parseSchema(manifestSchema, {
    ...input,
    schema_version: 4,
    context_type: 'project_status',
    approval: 'requires_detached_release',
    snapshot: {
      file: 'CANONICAL_CONTEXT_SNAPSHOT.md',
      bytes: snapshot.length,
      sha256: sha256(snapshot),
    },
  });
  validateManifest(m);
  const bytes = Buffer.from(canonical(m));
  return {
    manifest: bytes,
    snapshot,
    manifest_sha256: sha256(bytes),
    snapshot_sha256: sha256(snapshot),
  };
}

/**
 * Verifies exact manifest/snapshot hashes, canonical JSON serialization, UTF-8 validity,
 * and provenance contracts against expected entry digests.
 */
export function verifyPackage(
  manifest: Buffer,
  snapshot: Buffer,
  expected: Pick<Entry, 'manifest_sha256' | 'snapshot_sha256'>
): Manifest {
  if (sha256(manifest) !== expected.manifest_sha256 || sha256(snapshot) !== expected.snapshot_sha256) {
    reject('HASH_MISMATCH');
  }
  let raw: unknown;
  try {
    raw = JSON.parse(manifest.toString('utf8'));
  } catch {
    return reject('INVALID_JSON');
  }
  const m = parseSchema(manifestSchema, raw);
  validateManifest(m);
  if (
    !manifest.equals(Buffer.from(canonical(m))) ||
    m.snapshot.sha256 !== expected.snapshot_sha256 ||
    m.snapshot.bytes !== snapshot.length ||
    !Buffer.from(snapshot.toString('utf8')).equals(snapshot) ||
    snapshot.includes(0)
  ) {
    reject('PACKAGE_CONTRACT_MISMATCH');
  }
  return m;
}

/**
 * Verifies pinned historical schema 1-3 legacy pairs as immutable evidence without
 * implicitly promoting them into active schema-4 releases.
 */
export function verifyLegacyPair(manifest: Buffer, snapshot: Buffer, pinnedManifest: string): Record<string, unknown> {
  if (sha256(manifest) !== pinnedManifest) {
    reject('LEGACY_PIN_MISMATCH');
  }
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(manifest.toString('utf8')) as Record<string, unknown>;
  } catch {
    return reject('INVALID_JSON');
  }
  const snap = parsed.snapshot as { sha256?: unknown; bytes?: unknown } | undefined;
  if (
    typeof parsed.schema_version !== 'number' ||
    ![1, 2, 3].includes(parsed.schema_version) ||
    snap?.sha256 !== sha256(snapshot) ||
    snap?.bytes !== snapshot.length
  ) {
    reject('LEGACY_CONTRACT_MISMATCH');
  }
  return parsed;
}

/**
 * Verifies a signed detached release envelope against trust policy, key revocation,
 * Ed25519 signature, explicit human grant binding, destination pinning, and time validity.
 */
export function verifyRelease(bytes: Buffer, policy: Policy, now: number): Release {
  let value: unknown;
  try {
    value = JSON.parse(bytes.toString('utf8'));
  } catch {
    return reject('INVALID_JSON');
  }
  const release = parseSchema(releaseSchema, value);
  const payload = release.payload;
  if (!bytes.equals(Buffer.from(canonical(release)))) {
    reject('NON_CANONICAL_RELEASE');
  }
  unique(policy.keys.map((k) => k.key_id));
  unique(policy.consumers.map((c) => c.consumer_id));
  unique(payload.entries.map((e) => e.document_id));
  unique(payload.authorized_consumers);

  const key = policy.keys.find((k) => k.key_id === payload.key_id);
  if (!key) reject('UNKNOWN_SIGNING_KEY');
  if (key.status === 'revoked') reject('REVOKED_SIGNING_KEY');
  if (key.issuer !== payload.issuer || keyFingerprint(key.public_key_pem) !== key.fingerprint) {
    reject('UNTRUSTED_SIGNING_KEY');
  }

  if (!verifyCanonicalSignature(payload, release.signature, key.public_key_pem)) {
    reject('INVALID_SIGNATURE');
  }

  const payloadHash = sha256(canonical(payload));
  const hasHumanGrant = policy.human_grants.some(
    (g) =>
      g.approval_id === payload.approval_id &&
      g.approval_reference === payload.approval_reference &&
      g.issuer === payload.issuer &&
      g.release_payload_sha256 === payloadHash
  );
  if (!hasHumanGrant) reject('HUMAN_APPROVAL_MISSING');
  if (payload.destination_folder_id !== policy.destination_folder_id) {
    reject('DESTINATION_MISMATCH');
  }
  if (clock(payload.approved_at) > now || clock(payload.valid_until) <= clock(payload.approved_at)) {
    reject('INVALID_VALIDITY');
  }
  return release;
}

/**
 * Stores a verified package atomically into content-addressed storage (`sha256-<manifest>`).
 */
export async function storePackage(root: string, pkg: Package): Promise<string> {
  verifyPackage(pkg.manifest, pkg.snapshot, pkg);
  await ensureDirectory(root);
  const target = path.join(root, `sha256-${pkg.manifest_sha256}`);
  await safePath(target, 'directory', true);

  const exists = await fs
    .lstat(target)
    .then(() => true, (e: NodeJS.ErrnoException) => (e.code === 'ENOENT' ? false : Promise.reject(e)));

  if (exists) {
    if (
      !(await readSafe(path.join(target, 'manifest.json'))).equals(pkg.manifest) ||
      !(await readSafe(path.join(target, 'CANONICAL_CONTEXT_SNAPSHOT.md'))).equals(pkg.snapshot)
    ) {
      reject('IMMUTABLE_COLLISION');
    }
    return target;
  }

  const stage = await fs.mkdtemp(path.join(root, '.stage-'));
  try {
    await fs.writeFile(path.join(stage, 'manifest.json'), pkg.manifest, { flag: 'wx', mode: 0o600 });
    await fs.writeFile(path.join(stage, 'CANONICAL_CONTEXT_SNAPSHOT.md'), pkg.snapshot, {
      flag: 'wx',
      mode: 0o600,
    });
    try {
      await fs.rename(stage, target);
    } catch (e: unknown) {
      const err = e as NodeJS.ErrnoException;
      if (!err.code || !['EEXIST', 'ENOTEMPTY'].includes(err.code)) throw e;
      if (
        !(await readSafe(path.join(target, 'manifest.json'))).equals(pkg.manifest) ||
        !(await readSafe(path.join(target, 'CANONICAL_CONTEXT_SNAPSHOT.md'))).equals(pkg.snapshot)
      ) {
        reject('IMMUTABLE_COLLISION');
      }
    }
    return target;
  } finally {
    await fs.rm(stage, { recursive: true, force: true });
  }
}

/**
 * Computes structural deltas between two verified manifests and detects overlapping
 * contradictory claims (value changed while prior validity window still overlaps).
 * Note: Operates on raw manifests for internal conflict detection; consumer-facing
 * calls (`BridgeReader.sync()`, `BridgeReader.read()`, CLI, MCP) apply `evaluateContextAccess()`
 * sanitization before returning delta statements.
 */
export function statementDelta(before: Manifest | null, after: Manifest): StatementDelta {
  if (before && before.context_type !== after.context_type) {
    reject('DOCUMENT_TYPE_CHANGED');
  }
  const previousMap = new Map((before?.statements ?? []).map((s) => [s.id, s]));
  const added: Statement[] = [];
  const changed: { before: Statement; after: Statement }[] = [];
  const withdrawn: Statement[] = [];
  const conflicts: string[] = [];

  for (const s of after.statements) {
    const prior = previousMap.get(s.id);
    previousMap.delete(s.id);
    if (!prior) {
      added.push(s);
    } else if (canonical(prior) !== canonical(s)) {
      changed.push({ before: prior, after: s });
      if (
        s.value !== prior.value &&
        (clock(s.observed_at) <= clock(prior.observed_at) ||
          prior.valid_until === null ||
          clock(prior.valid_until) > clock(s.observed_at))
      ) {
        conflicts.push(s.id);
      }
    }
  }
  withdrawn.push(...previousMap.values());
  return { added, changed, withdrawn, conflicts };
}
