import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import {
  BridgeError,
  BridgeReader,
  LocalTransport,
  canonical,
  ensureDirectory,
  keyFingerprint,
  preparePackage,
  sha256,
  signCanonicalPayload,
  storePackage,
  writeImmutable,
  type Package,
  type Policy,
  type ReleasePayload,
} from '../../src/index.js';

export const assertBridgeCode =
  (code: string) =>
  (err: unknown): boolean =>
    err instanceof BridgeError && err.code === code;

export const assertBridgeRejects = async (fn: () => Promise<unknown>, code: string) => {
  await assert.rejects(fn, assertBridgeCode(code));
};

export type SyntheticWorkspace = {
  dir: string;
  transportDir: string;
  stateDir: string;
  policyPath: string;
  keyPair: crypto.KeyPairKeyObjectResult;
  publicKeyPem: string;
  policy: Policy;
  releases: { hash: string; payload: ReleasePayload; pkg: Package }[];
  documentId: string;
  consumerId: string;
  nowMs: number;
  at: (offsetMs: number) => string;
  makePackage: (
    version: string,
    predecessorManifest: string | null,
    value: string,
    observedAt: string,
    statementValidUntil: string | null,
    overrides?: Partial<{
      document_id: string;
      scope: string;
      issuer: string;
      created_at: string;
      valid_until: string;
      statement_id: string;
      snapshot_text: string;
    }>
  ) => Package;
  releasePackage: (
    pkg: Package,
    opts?: Partial<{
      sequence: number;
      predecessor_sha256: string | null;
      approved_at: string;
      valid_until: string;
      authorized_consumers: string[];
      key_id: string;
      issuer: string;
      approval_id: string;
      grant: boolean;
      extraEntries: ReleasePayload['entries'];
    }>
  ) => Promise<{ hash: string; payload: ReleasePayload }>;
  writePolicy: () => Promise<void>;
  reader: (consumerId?: string, nowFn?: () => number) => BridgeReader;
};

export async function createSyntheticWorkspace(
  rootDir?: string,
  baseNowMs = Date.UTC(2026, 5, 1, 12, 0, 0)
): Promise<SyntheticWorkspace> {
  const dir = rootDir
    ? await fs.mkdtemp(path.join(rootDir, 'case-'))
    : await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), 'cb-core-test-'));

  const transportDir = path.join(dir, 'transport');
  const stateDir = path.join(dir, 'state');
  const policyPath = path.join(dir, 'policy.json');

  await ensureDirectory(transportDir);
  await ensureDirectory(path.join(transportDir, 'releases'));
  await ensureDirectory(path.join(transportDir, 'packages'));
  await ensureDirectory(stateDir);

  const keyPair = crypto.generateKeyPairSync('ed25519');
  const publicKeyPem = keyPair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const documentId = 'synthetic.project-status';
  const consumerId = 'assistant-alpha';

  const policy: Policy = {
    schema_version: 1,
    destination_folder_id: 'synthetic-transport-root',
    genesis_release_sha256: null,
    legacy_manifest_sha256: [],
    keys: [
      {
        key_id: 'key-primary',
        issuer: 'synthetic-maintainer',
        public_key_pem: publicKeyPem,
        fingerprint: keyFingerprint(publicKeyPem),
        status: 'active',
      },
    ],
    human_grants: [],
    consumers: [
      {
        consumer_id: consumerId,
        enabled: true,
        scopes: ['architecture'],
        document_ids: [documentId],
      },
    ],
  };

  const releases: { hash: string; payload: ReleasePayload; pkg: Package }[] = [];
  const at = (offsetMs: number) => new Date(baseNowMs + offsetMs).toISOString();

  const makePackage: SyntheticWorkspace['makePackage'] = (
    version,
    predecessorManifest,
    value,
    observedAt,
    statementValidUntil,
    overrides = {}
  ) => {
    const doc = overrides.document_id ?? documentId;
    const scope = overrides.scope ?? 'architecture';
    const issuer = overrides.issuer ?? 'synthetic-maintainer';
    const statementId = overrides.statement_id ?? 'arch-decision';
    const snapshot = Buffer.from(
      overrides.snapshot_text ?? `# Synthetic Snapshot ${version}\n\n${value}\n`
    );
    return preparePackage(snapshot, {
      document_id: doc,
      context_version: version,
      scope,
      issuer,
      created_at: overrides.created_at ?? observedAt,
      observed_at: observedAt,
      valid_until: overrides.valid_until ?? at(48 * 3600 * 1000),
      source_base_commit: 'b'.repeat(40),
      predecessor_manifest_sha256: predecessorManifest,
      sources: [{ ref: 'docs/status.md', sha256: sha256(snapshot) }],
      statements: [
        {
          id: statementId,
          value,
          source_ref: 'docs/status.md',
          source_sha256: sha256(snapshot),
          evidence_state: 'VERIFIED',
          observed_at: observedAt,
          valid_until: statementValidUntil,
        },
      ],
    });
  };

  const writePolicy = async () => {
    await fs.writeFile(policyPath, canonical(policy), { mode: 0o600 });
  };

  const releasePackage: SyntheticWorkspace['releasePackage'] = async (pkg, opts = {}) => {
    await storePackage(path.join(transportDir, 'packages'), pkg);
    const manifestObj = JSON.parse(pkg.manifest.toString('utf8')) as {
      document_id: string;
      context_version: string;
      scope: string;
    };
    const sequence = opts.sequence ?? releases.length;
    const predecessor =
      opts.predecessor_sha256 !== undefined
        ? opts.predecessor_sha256
        : sequence > 0
          ? releases[sequence - 1]?.hash ?? null
          : null;

    const payload: ReleasePayload = {
      schema_version: 1,
      issuer: opts.issuer ?? 'synthetic-maintainer',
      key_id: opts.key_id ?? 'key-primary',
      approval_id: opts.approval_id ?? `approval-${sequence}`,
      approval_reference: `synthetic-approval-ref-${sequence}`,
      sequence,
      predecessor_sha256: predecessor,
      destination_folder_id: policy.destination_folder_id,
      approved_at: opts.approved_at ?? at(sequence * 1000),
      valid_until: opts.valid_until ?? at(48 * 3600 * 1000),
      authorized_consumers: opts.authorized_consumers ?? [consumerId],
      entries: [
        {
          document_id: manifestObj.document_id,
          context_version: manifestObj.context_version,
          manifest_sha256: pkg.manifest_sha256,
          snapshot_sha256: pkg.snapshot_sha256,
          scope: manifestObj.scope,
          folder_id: `folder-${sequence}`,
          manifest_file_id: `manifest-${sequence}`,
          snapshot_file_id: `snapshot-${sequence}`,
        },
        ...(opts.extraEntries ?? []),
      ],
    };

    const releaseBytes = Buffer.from(
      canonical({
        payload,
        signature: signCanonicalPayload(payload, keyPair.privateKey),
      })
    );
    const hash = sha256(releaseBytes);
    await writeImmutable(path.join(transportDir, 'releases', `sha256-${hash}.json`), releaseBytes);
    policy.genesis_release_sha256 ??= hash;
    if (opts.grant !== false) {
      policy.human_grants.push({
        approval_id: payload.approval_id,
        approval_reference: payload.approval_reference,
        issuer: payload.issuer,
        release_payload_sha256: sha256(canonical(payload)),
      });
    }
    await writePolicy();
    releases.push({ hash, payload, pkg });
    return { hash, payload };
  };

  await writePolicy();

  const reader = (id = consumerId, nowFn: () => number = () => baseNowMs + 5_000) =>
    new BridgeReader(
      new LocalTransport(transportDir),
      stateDir,
      id,
      async () => policy,
      nowFn
    );

  return {
    dir,
    transportDir,
    stateDir,
    policyPath,
    keyPair,
    publicKeyPem,
    policy,
    releases,
    documentId,
    consumerId,
    nowMs: baseNowMs,
    at,
    makePackage,
    releasePackage,
    writePolicy,
    reader,
  };
}
