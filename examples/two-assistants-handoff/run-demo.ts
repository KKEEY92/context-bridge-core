import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ProvenanceLog } from '../../src/audit/provenanceLog.js';
import { canonical, keyFingerprint, sha256, signCanonicalPayload } from '../../src/core/crypto.js';
import { BridgeError } from '../../src/core/errors.js';
import { ensureDirectory, writeImmutable } from '../../src/core/fsSafe.js';
import { preparePackage, storePackage, verifyRelease } from '../../src/core/package.js';
import { parsePolicy, type Policy, type ReleasePayload } from '../../src/core/schemas.js';
import { LocalTransport } from '../../src/core/transport.js';
import { createBridgeReader } from '../../src/governance/host.js';
import { evaluateContextAccess } from '../../src/governance/policyGate.js';
import { ProposalStore } from '../../src/governance/proposals.js';
import { BridgeHandoff } from '../../src/handoff/handoff.js';

export type DemoReport = {
  project: string;
  evidence: 'synthetic_local_two_assistant_handoff';
  local_transport_only: boolean;
  private_key_files_found_on_disk: number;
  private_key_persisted: boolean;
  document_id: string;
  versions_published: string[];
  assistant_a_read_version: string;
  assistant_b_conflict_code: string;
  assistant_b_final_version: string;
  privacy_gate_denied_items: { id: string; reason: string }[];
  privacy_gate_redacted_sample: string;
  audit_chain_valid: boolean;
  audit_event_count: number;
  audit_head_sha256: string | null;
  audit_summary: Awaited<ReturnType<ProvenanceLog['summary']>>;
};

const PRIVATE_PEM_SCAN_RE = /-----BEGIN\s+(?:[A-Z0-9]+\s+)*PRIVATE\s+KEY-----/i;

async function countPrivateKeyMatchesOnDisk(dir: string, derBase64: string): Promise<number> {
  let matches = 0;
  const entries = await fs.readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      matches += await countPrivateKeyMatchesOnDisk(full, derBase64);
    } else if (entry.isFile()) {
      const content = await fs.readFile(full, 'utf8');
      if (PRIVATE_PEM_SCAN_RE.test(content) || content.includes(derBase64)) {
        matches += 1;
      }
    }
  }
  return matches;
}

/**
 * Runs a self-contained synthetic two-assistant handoff on a fictional OSS project (`meridian-cli`).
 * All keys and artifacts stay strictly local; no external providers or real user data are used.
 */
export async function runTwoAssistantsDemo(outputDir?: string): Promise<DemoReport> {
  const ephemeral = !outputDir;
  const root = outputDir
    ? path.resolve(outputDir)
    : await fs.mkdtemp(path.join(await fs.realpath(os.tmpdir()), 'context-bridge-core-demo-'));

  if (outputDir) {
    await fs.mkdir(root, { mode: 0o700 });
  }

  try {
    const transportRoot = path.join(root, 'transport');
    const stateRoot = path.join(root, 'state');
    const handoffRoot = path.join(root, 'handoff');
    const proposalsRoot = path.join(root, 'proposals');
    const auditRoot = path.join(root, 'audit');
    const policyPath = path.join(root, 'policy.json');

    for (const dir of [
      transportRoot,
      path.join(transportRoot, 'releases'),
      path.join(transportRoot, 'packages'),
      stateRoot,
      handoffRoot,
      proposalsRoot,
      auditRoot,
    ]) {
      await ensureDirectory(dir);
    }

    // Ephemeral Ed25519 maintainer key kept strictly in memory.
    const keyPair = crypto.generateKeyPairSync('ed25519');
    const publicKeyPem = keyPair.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const privateKeyDerB64 = keyPair.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
    const documentId = 'meridian-cli.project-status';
    const keyId = 'maintainer-demo-key';
    const issuer = 'human-maintainer';

    let clockMs = Date.now() - 10_000;
    const now = () => clockMs;
    const advanceMs = (delta: number) => {
      clockMs += delta;
      return clockMs;
    };

    const policy: Policy = {
      schema_version: 1,
      destination_folder_id: 'synthetic-meridian-transport',
      genesis_release_sha256: null,
      legacy_manifest_sha256: [],
      keys: [
        {
          key_id: keyId,
          issuer,
          public_key_pem: publicKeyPem,
          fingerprint: keyFingerprint(publicKeyPem),
          status: 'active',
        },
      ],
      human_grants: [],
      consumers: [
        {
          consumer_id: 'assistant-a',
          enabled: true,
          scopes: ['architecture'],
          document_ids: [documentId],
        },
        {
          consumer_id: 'assistant-b',
          enabled: true,
          scopes: ['architecture', 'release'],
          document_ids: [documentId],
        },
      ],
    };

    const auditLog = new ProvenanceLog(auditRoot, now);
    await auditLog.init();

    // 1. Human maintainer publishes initial signed snapshot v0.1.0 (scope: architecture).
    const initialSnapshot = Buffer.from(
      '# meridian-cli — Canonical Project Context (v0.1.0)\n\n' +
        '- Parser core uses zero-copy token streaming.\n' +
        '- Architecture phase awaiting CLI flag specification.\n'
    );
    const validUntil = new Date(clockMs + 24 * 60 * 60 * 1000).toISOString();
    const initialPkg = preparePackage(initialSnapshot, {
      document_id: documentId,
      context_version: '0.1.0',
      scope: 'architecture',
      issuer,
      created_at: new Date(clockMs).toISOString(),
      observed_at: new Date(clockMs).toISOString(),
      valid_until: validUntil,
      source_base_commit: 'a'.repeat(40),
      predecessor_manifest_sha256: null,
      sources: [{ ref: 'docs/architecture-notes.md', sha256: sha256(initialSnapshot) }],
      statements: [
        {
          id: 'parser-streaming-core',
          value: 'Markdown parser uses deterministic zero-copy streaming tokens.',
          source_ref: 'docs/architecture-notes.md',
          source_sha256: sha256(initialSnapshot),
          evidence_state: 'VERIFIED',
          observed_at: new Date(clockMs).toISOString(),
          valid_until: validUntil,
        },
      ],
    });
    await storePackage(path.join(transportRoot, 'packages'), initialPkg);

    const genesisPayload: ReleasePayload = {
      schema_version: 1,
      issuer,
      key_id: keyId,
      approval_id: 'approval-001',
      approval_reference: 'synthetic-demo-genesis-release',
      sequence: 0,
      predecessor_sha256: null,
      destination_folder_id: policy.destination_folder_id,
      approved_at: new Date(clockMs).toISOString(),
      valid_until: validUntil,
      authorized_consumers: ['assistant-a', 'assistant-b'],
      entries: [
        {
          document_id: documentId,
          context_version: '0.1.0',
          manifest_sha256: initialPkg.manifest_sha256,
          snapshot_sha256: initialPkg.snapshot_sha256,
          scope: 'architecture',
          folder_id: 'pkg-0-1-0',
          manifest_file_id: 'manifest-0-1-0',
          snapshot_file_id: 'snapshot-0-1-0',
        },
      ],
    };
    const genesisBytes = Buffer.from(
      canonical({
        payload: genesisPayload,
        signature: signCanonicalPayload(genesisPayload, keyPair.privateKey),
      })
    );
    const genesisHash = sha256(genesisBytes);
    await writeImmutable(path.join(transportRoot, 'releases', `sha256-${genesisHash}.json`), genesisBytes);

    policy.genesis_release_sha256 = genesisHash;
    policy.human_grants.push({
      approval_id: genesisPayload.approval_id,
      approval_reference: genesisPayload.approval_reference,
      issuer,
      release_payload_sha256: sha256(canonical(genesisPayload)),
    });
    await fs.writeFile(policyPath, canonical(policy), { mode: 0o600 });

    // 2. Privacy & Permission Gate check before Assistant A receives context slices.
    const rawCandidateSlices = [
      {
        id: 'slice-arch',
        scope: 'architecture',
        sensitivity: 'private' as const,
        sourceRef: 'notes/telemetry-example.md',
        content: 'Synthetic CI runner endpoint 192.0.2.42 operated by maintainer-contact@example.com.',
      },
      {
        id: 'slice-restricted-secret',
        scope: 'architecture',
        sensitivity: 'restricted' as const,
        sourceRef: 'notes/internal-keys.md',
        content: 'Restricted deployment credential material must not cross boundaries.',
      },
      {
        id: 'slice-release-only',
        scope: 'release',
        sensitivity: 'public' as const,
        sourceRef: 'notes/release-checklist.md',
        content: 'Release signing gate checklist.',
      },
    ];

    const gateDenyCheck = evaluateContextAccess(rawCandidateSlices, {
      assistantId: 'assistant-a',
      allowedScopes: ['architecture'],
    });
    if (gateDenyCheck.allowed) {
      throw new Error('Expected privacy gate to deny restricted and unauthorized scope items');
    }
    await auditLog.append({
      phase: 'policy_denied',
      assistant_id: 'assistant-a',
      document_id: documentId,
      context_version: '0.1.0',
      manifest_sha256: initialPkg.manifest_sha256,
      details: {
        denied_count: gateDenyCheck.blockedItems.length,
        reasons: gateDenyCheck.blockedItems.map((b) => `${b.id}:${b.reason}`).join(','),
      },
    });
    const sanitizedSample = gateDenyCheck.sanitizedItems[0]?.content ?? '';

    // 3. Assistant A checks in, reads v0.1.0, completes a handoff task, and submits Proposal #1.
    advanceMs(500);
    const readerA = await createBridgeReader({
      consumer: 'assistant-a',
      policyPath,
      stateRoot,
      transport: { kind: 'local', root: transportRoot },
      now,
    });
    const handoffA = new BridgeHandoff(readerA, path.join(handoffRoot, 'assistant-a'), now, auditLog);
    const proposals = new ProposalStore(proposalsRoot, now);

    await auditLog.append({
      phase: 'check_in',
      assistant_id: 'assistant-a',
      document_id: documentId,
      details: { role: 'architecture-assistant' },
    });
    const readA = await readerA.read(documentId);
    if (readA.state === 'conflict') throw new Error('Unexpected conflict for Assistant A');

    // Assistant B also inspects v0.1.0 early (will later submit a stale proposal against v0.1.0).
    const readerB = await createBridgeReader({
      consumer: 'assistant-b',
      policyPath,
      stateRoot,
      transport: { kind: 'local', root: transportRoot },
      now,
    });
    await auditLog.append({
      phase: 'check_in',
      assistant_id: 'assistant-b',
      document_id: documentId,
      details: { role: 'release-assistant' },
    });
    const staleViewB = await readerB.read(documentId);
    if (staleViewB.state === 'conflict') throw new Error('Unexpected conflict for Assistant B');
    await auditLog.append({
      phase: 'read',
      assistant_id: 'assistant-b',
      document_id: documentId,
      context_version: staleViewB.context_version,
      manifest_sha256: staleViewB.manifest_sha256,
      details: { action: 'initial_snapshot_read' },
    });

    await handoffA.start(documentId, 'arch-spec-review');
    await handoffA.complete(documentId, 'arch-spec-review', {
      task_summary: 'Verified parser streaming invariant and drafted CLI flag contract.',
      artifacts: ['docs/cli-flags-draft.md'],
      next_step: 'submit_change_proposal',
      source_refs: ['parser-streaming-core'],
    });

    await proposals.submitProposal(
      {
        proposal_id: 'prop-arch-001',
        assistant_id: 'assistant-a',
        document_id: documentId,
        scope: 'architecture',
        base_context_version: readA.context_version,
        base_manifest_sha256: readA.manifest_sha256,
        summary: 'Add verified CLI flag contract statement for meridian-cli',
        patches: [
          {
            op: 'add',
            statement_id: 'cli-flag-contract',
            value: 'CLI exposes --check and --format=json flags with deterministic exit codes.',
            evidence_state: 'VERIFIED',
          },
        ],
        proposed_snapshot:
          '# meridian-cli — Canonical Project Context (v0.2.0)\n\n' +
          '- Parser core uses zero-copy token streaming.\n' +
          '- CLI exposes --check and --format=json flags with deterministic exit codes.\n',
      },
      readerA,
      policy,
      auditLog
    );

    // 4. Human maintainer reviews and approves Proposal #1 -> publishes v0.2.0.
    advanceMs(500);
    await proposals.approveProposalAndPublish({
      proposalId: 'prop-arch-001',
      approverId: issuer,
      approvalId: 'approval-002',
      approvalReference: 'human-approved-prop-arch-001',
      nextVersion: '0.2.0',
      privateKey: keyPair.privateKey,
      keyId,
      issuer,
      transportRoot,
      policyPath,
      reader: readerA,
      auditLog,
    });

    // 5. Assistant B attempts to submit a proposal using its stale v0.1.0 base hash -> BASE_HASH_CONFLICT.
    advanceMs(500);
    let conflictCode = 'NONE';
    const currentPolicy = parsePolicy(JSON.parse(await fs.readFile(policyPath, 'utf8')));
    try {
      await proposals.submitProposal(
        {
          proposal_id: 'prop-stale-002',
          assistant_id: 'assistant-b',
          document_id: documentId,
          scope: 'architecture',
          base_context_version: staleViewB.context_version,
          base_manifest_sha256: staleViewB.manifest_sha256,
          summary: 'Stale release readiness note based on outdated v0.1.0 hash',
          patches: [
            {
              op: 'add',
              statement_id: 'release-gate-stale',
              value: 'Stale claim written without syncing v0.2.0.',
              evidence_state: 'PARTIAL',
            },
          ],
          proposed_snapshot: '# Stale snapshot draft\n',
        },
        readerB,
        currentPolicy,
        auditLog
      );
    } catch (e) {
      if (e instanceof BridgeError) conflictCode = e.code;
      else throw e;
    }
    if (conflictCode !== 'BASE_HASH_CONFLICT') {
      throw new Error(`Expected BASE_HASH_CONFLICT, got ${conflictCode}`);
    }

    // 6. Assistant B syncs cleanly to v0.2.0, inspects delta, and submits fresh Proposal #3.
    advanceMs(500);
    const freshViewB = await readerB.read(documentId);
    if (freshViewB.state === 'conflict') throw new Error('Unexpected conflict after resync');
    await auditLog.append({
      phase: 'read',
      assistant_id: 'assistant-b',
      document_id: documentId,
      context_version: freshViewB.context_version,
      manifest_sha256: freshViewB.manifest_sha256,
      details: {
        action: 'resynced_after_conflict',
        delta_added: freshViewB.delta?.added.map((s) => s.id).join(',') ?? '',
      },
    });

    await proposals.submitProposal(
      {
        proposal_id: 'prop-rel-003',
        assistant_id: 'assistant-b',
        document_id: documentId,
        scope: 'architecture',
        base_context_version: freshViewB.context_version,
        base_manifest_sha256: freshViewB.manifest_sha256,
        summary: 'Add release verification gate statement anchored to v0.2.0',
        patches: [
          {
            op: 'add',
            statement_id: 'release-checksum-gate',
            value: 'Release tarballs include reproducible SHA-256 manifest verification.',
            evidence_state: 'VERIFIED',
          },
        ],
        proposed_snapshot:
          '# meridian-cli — Canonical Project Context (v0.3.0)\n\n' +
          '- Parser core uses zero-copy token streaming.\n' +
          '- CLI exposes --check and --format=json flags with deterministic exit codes.\n' +
          '- Release tarballs include reproducible SHA-256 manifest verification.\n',
      },
      readerB,
      currentPolicy,
      auditLog
    );

    // 7. Human maintainer approves Proposal #3 -> publishes v0.3.0; Assistant B reads and records usage.
    advanceMs(500);
    await proposals.approveProposalAndPublish({
      proposalId: 'prop-rel-003',
      approverId: issuer,
      approvalId: 'approval-003',
      approvalReference: 'human-approved-prop-rel-003',
      nextVersion: '0.3.0',
      privateKey: keyPair.privateKey,
      keyId,
      issuer,
      transportRoot,
      policyPath,
      reader: readerB,
      auditLog,
    });

    advanceMs(500);
    const finalReadB = await readerB.read(documentId);
    if (finalReadB.state === 'conflict') throw new Error('Unexpected final conflict');
    await auditLog.append({
      phase: 'read',
      assistant_id: 'assistant-b',
      document_id: documentId,
      context_version: finalReadB.context_version,
      manifest_sha256: finalReadB.manifest_sha256,
      details: { action: 'final_verified_read' },
    });

    const handoffB = new BridgeHandoff(readerB, path.join(handoffRoot, 'assistant-b'), now, auditLog);
    await handoffB.start(documentId, 'release-manifest-check');
    await handoffB.complete(documentId, 'release-manifest-check', {
      task_summary: 'Verified v0.3.0 release checksum and CLI contract statements.',
      artifacts: ['release/SHA256SUMS'],
      next_step: 'ready_for_human_tag',
      source_refs: ['cli-flag-contract', 'release-checksum-gate'],
    });

    await auditLog.append({
      phase: 'check_out',
      assistant_id: 'assistant-a',
      document_id: documentId,
      context_version: readA.context_version,
      manifest_sha256: readA.manifest_sha256,
      details: { status: 'completed' },
    });
    await auditLog.append({
      phase: 'check_out',
      assistant_id: 'assistant-b',
      document_id: documentId,
      context_version: finalReadB.context_version,
      manifest_sha256: finalReadB.manifest_sha256,
      details: { status: 'completed' },
    });

    // Derive runtime evidence dynamically from transport releases and on-disk workspace scan.
    const finalPolicy = parsePolicy(JSON.parse(await fs.readFile(policyPath, 'utf8')));
    const listedReleases = await new LocalTransport(transportRoot).listReleases();
    const verifiedReleases = listedReleases.releases
      .map((item) => verifyRelease(item.bytes, finalPolicy, now()))
      .sort((a, b) => a.payload.sequence - b.payload.sequence);
    const publishedVersions = verifiedReleases.flatMap((r) =>
      r.payload.entries
        .filter((e) => e.document_id === documentId)
        .map((e) => e.context_version)
    );

    const privateKeyMatches = await countPrivateKeyMatchesOnDisk(root, privateKeyDerB64);
    const localTransportOnly =
      readerA.transport instanceof LocalTransport && readerB.transport instanceof LocalTransport;

    const chainCheck = await auditLog.verifyChain();
    const auditSummary = await auditLog.summary();

    return {
      project: 'meridian-cli',
      evidence: 'synthetic_local_two_assistant_handoff',
      local_transport_only: localTransportOnly,
      private_key_files_found_on_disk: privateKeyMatches,
      private_key_persisted: privateKeyMatches > 0,
      document_id: documentId,
      versions_published: publishedVersions,
      assistant_a_read_version: readA.context_version,
      assistant_b_conflict_code: conflictCode,
      assistant_b_final_version: finalReadB.context_version,
      privacy_gate_denied_items: gateDenyCheck.blockedItems,
      privacy_gate_redacted_sample: sanitizedSample,
      audit_chain_valid: chainCheck.valid,
      audit_event_count: chainCheck.valid ? chainCheck.count : 0,
      audit_head_sha256: chainCheck.valid ? chainCheck.head_sha256 : null,
      audit_summary: auditSummary,
    };
  } finally {
    if (ephemeral) {
      await fs.rm(root, { recursive: true, force: true });
    }
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const jsonOnly = args.includes('--json');
  const outIdx = args.indexOf('--out');
  const outDir = outIdx >= 0 ? args[outIdx + 1] : undefined;

  runTwoAssistantsDemo(outDir)
    .then((report) => {
      if (jsonOnly) {
        process.stdout.write(canonical(report));
        return;
      }
      console.log('=== context-bridge-core: Two-Assistant Synthetic Handoff Demo ===');
      console.log(`Project:                ${report.project} (${report.document_id})`);
      console.log(`Published Versions:     ${report.versions_published.join(' -> ')}`);
      console.log(`Local Transport Only:   ${report.local_transport_only}`);
      console.log(`Private Keys on Disk:   ${report.private_key_files_found_on_disk} (persisted=${report.private_key_persisted})`);
      console.log(`Assistant A Read:       v${report.assistant_a_read_version}`);
      console.log(`Privacy Gate Denied:    ${report.privacy_gate_denied_items.map((i) => `${i.id} (${i.reason})`).join(', ')}`);
      console.log(`PII Redacted Sample:    ${report.privacy_gate_redacted_sample}`);
      console.log(`Assistant B Conflict:   ${report.assistant_b_conflict_code} (stale v0.1.0 proposal rejected)`);
      console.log(`Assistant B Final:      v${report.assistant_b_final_version}`);
      console.log(`Audit Chain Valid:      ${report.audit_chain_valid} (${report.audit_event_count} hash-chained events)`);
      console.log(`Audit Head SHA-256:     ${report.audit_head_sha256}`);
      console.log('\nAssistant Provenance Summary:');
      console.log(JSON.stringify(report.audit_summary, null, 2));
    })
    .catch((err) => {
      console.error('Demo failed:', err instanceof BridgeError ? err.code : String(err));
      process.exitCode = 1;
    });
}
