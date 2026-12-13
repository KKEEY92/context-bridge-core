import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import type { ProvenanceLog } from '../audit/provenanceLog.js';
import { canonical, sha256, signCanonicalPayload } from '../core/crypto.js';
import { reject } from '../core/errors.js';
import { ensureDirectory, readSafe, safePath, writeImmutable } from '../core/fsSafe.js';
import { newerVersion, preparePackage, storePackage } from '../core/package.js';
import type { BridgeReader } from '../core/reader.js';
import {
  evidenceStateSchema,
  hashSchema,
  idSchema,
  parsePolicy,
  parseSchema,
  timestampSchema,
  versionSchema,
  type Policy,
  type ReleasePayload,
  type Statement,
} from '../core/schemas.js';
import { assertDraftSafeForStaging, isInstructionOrRoleInjection } from './policyGate.js';
import { createBridgeReader } from './host.js';

async function withPublishLock<T>(
  transportRoot: string,
  proposalId: string,
  fn: () => Promise<T>
): Promise<T> {
  await safePath(transportRoot, 'directory');
  const lockPath = path.join(transportRoot, '.publish.lock');
  const deadline = Date.now() + 5000;
  let acquired = false;
  while (!acquired) {
    try {
      const handle = await fs.open(lockPath, 'wx', 0o600);
      try {
        await handle.writeFile(
          canonical({
            pid: process.pid,
            proposal_id: proposalId,
            acquired_at: new Date().toISOString(),
          })
        );
      } finally {
        await handle.close();
      }
      acquired = true;
    } catch (e: unknown) {
      const err = e as NodeJS.ErrnoException;
      if (err.code !== 'EEXIST') throw e;
      if (Date.now() >= deadline) reject('PUBLISH_LOCK_TIMEOUT');
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
  }
  try {
    return await fn();
  } finally {
    await fs.unlink(lockPath).catch(() => undefined);
  }
}

export const statementPatchSchema = z.discriminatedUnion('op', [
  z
    .object({
      op: z.literal('add'),
      statement_id: idSchema,
      value: z.string().min(1).max(2000),
      evidence_state: evidenceStateSchema,
      valid_until: timestampSchema.nullable().optional(),
    })
    .strict(),
  z
    .object({
      op: z.literal('update'),
      statement_id: idSchema,
      value: z.string().min(1).max(2000),
      evidence_state: evidenceStateSchema,
      valid_until: timestampSchema.nullable().optional(),
    })
    .strict(),
  z
    .object({
      op: z.literal('withdraw'),
      statement_id: idSchema,
    })
    .strict(),
]);

export type StatementPatch = z.infer<typeof statementPatchSchema>;

export const changeProposalInputSchema = z
  .object({
    proposal_id: idSchema,
    assistant_id: idSchema,
    document_id: idSchema,
    scope: idSchema,
    base_context_version: versionSchema,
    base_manifest_sha256: hashSchema,
    summary: z.string().min(1).max(500),
    patches: z.array(statementPatchSchema).min(1).max(50),
    proposed_snapshot: z.string().min(1).max(512 * 1024),
  })
  .strict();

export type ChangeProposalInput = z.infer<typeof changeProposalInputSchema>;

export const changeProposalSchema = changeProposalInputSchema.extend({
  schema_version: z.literal(1),
  submitted_at: timestampSchema,
  status: z.literal('pending_human_review'),
});

export type ChangeProposal = z.infer<typeof changeProposalSchema>;

export const proposalDecisionSchema = z
  .object({
    schema_version: z.literal(1),
    proposal_id: idSchema,
    decision: z.enum(['approved', 'rejected']),
    reviewer_id: idSchema,
    decided_at: timestampSchema,
    reason: z.string().min(1).max(500),
    published_context_version: versionSchema.nullable(),
    published_manifest_sha256: hashSchema.nullable(),
    published_release_sha256: hashSchema.nullable(),
  })
  .strict();

export type ProposalDecision = z.infer<typeof proposalDecisionSchema>;

/**
 * Manages human-governed Change Proposals submitted by AI assistants.
 * Assistants can never write directly to canonical snapshots; every proposal is
 * pinned to a `base_manifest_sha256` and fails closed on stale or conflicting writes.
 */
export class ProposalStore {
  constructor(
    readonly root: string,
    readonly now: () => number = Date.now
  ) {}

  private async dirs(): Promise<{ proposals: string; decisions: string }> {
    await ensureDirectory(this.root);
    const proposals = path.join(this.root, 'proposals');
    const decisions = path.join(this.root, 'decisions');
    await ensureDirectory(proposals);
    await ensureDirectory(decisions);
    return { proposals, decisions };
  }

  async submitProposal(
    rawInput: ChangeProposalInput,
    reader: BridgeReader,
    policy: Policy,
    auditLog?: ProvenanceLog
  ): Promise<ChangeProposal> {
    const input = parseSchema(changeProposalInputSchema, rawInput);
    if (input.assistant_id !== reader.consumer) {
      await auditLog?.append({
        phase: 'policy_denied',
        assistant_id: reader.consumer,
        document_id: input.document_id,
        details: {
          reason: 'ASSISTANT_IDENTITY_MISMATCH',
          claimed_assistant_id: input.assistant_id,
          proposal_id: input.proposal_id,
        },
      });
      reject('ASSISTANT_IDENTITY_MISMATCH');
    }
    const consumer = policy.consumers.find((c) => c.consumer_id === input.assistant_id);

    if (!consumer?.enabled || !consumer.document_ids.includes(input.document_id)) {
      await auditLog?.append({
        phase: 'policy_denied',
        assistant_id: input.assistant_id,
        document_id: input.document_id,
        details: { reason: 'CONSUMER_NOT_AUTHORIZED', proposal_id: input.proposal_id },
      });
      reject('CONSUMER_NOT_AUTHORIZED');
    }
    if (!consumer.scopes.includes(input.scope)) {
      await auditLog?.append({
        phase: 'policy_denied',
        assistant_id: input.assistant_id,
        document_id: input.document_id,
        details: { reason: 'SCOPE_NOT_AUTHORIZED', scope: input.scope, proposal_id: input.proposal_id },
      });
      reject('SCOPE_NOT_AUTHORIZED');
    }

    assertDraftSafeForStaging(input.summary);
    assertDraftSafeForStaging(input.proposed_snapshot);
    if (isInstructionOrRoleInjection(`proposal/${input.proposal_id}`, input.proposed_snapshot)) {
      reject('ROLE_INJECTION_BLOCKED');
    }
    for (const patch of input.patches) {
      if (patch.op !== 'withdraw') {
        assertDraftSafeForStaging(patch.value);
        if (isInstructionOrRoleInjection(`patch/${patch.statement_id}`, patch.value)) {
          reject('ROLE_INJECTION_BLOCKED');
        }
      }
    }

    const current = await reader.read(input.document_id);
    if (current.state === 'conflict') {
      reject('CONTEXT_CONFLICT');
    }
    if (current.manifest.scope !== input.scope) {
      await auditLog?.append({
        phase: 'policy_denied',
        assistant_id: input.assistant_id,
        document_id: input.document_id,
        context_version: current.context_version,
        manifest_sha256: current.manifest_sha256,
        details: { reason: 'SCOPE_MISMATCH', scope: input.scope, proposal_id: input.proposal_id },
      });
      reject('SCOPE_NOT_AUTHORIZED');
    }

    if (
      input.base_manifest_sha256 !== current.manifest_sha256 ||
      input.base_context_version !== current.context_version
    ) {
      await auditLog?.append({
        phase: 'proposal_conflict',
        assistant_id: input.assistant_id,
        document_id: input.document_id,
        context_version: current.context_version,
        manifest_sha256: current.manifest_sha256,
        details: {
          proposal_id: input.proposal_id,
          expected_base_sha256: input.base_manifest_sha256,
          actual_head_sha256: current.manifest_sha256,
          expected_base_version: input.base_context_version,
          actual_head_version: current.context_version,
          reason: 'BASE_HASH_CONFLICT',
        },
      });
      reject('BASE_HASH_CONFLICT');
    }

    const proposal: ChangeProposal = parseSchema(changeProposalSchema, {
      ...input,
      schema_version: 1,
      submitted_at: new Date(this.now()).toISOString(),
      status: 'pending_human_review',
    });

    const { proposals } = await this.dirs();
    await writeImmutable(
      path.join(proposals, `${proposal.proposal_id}.json`),
      Buffer.from(canonical(proposal))
    );

    await auditLog?.append({
      phase: 'proposal_submitted',
      assistant_id: proposal.assistant_id,
      document_id: proposal.document_id,
      context_version: proposal.base_context_version,
      manifest_sha256: proposal.base_manifest_sha256,
      details: {
        proposal_id: proposal.proposal_id,
        patch_count: proposal.patches.length,
        summary: proposal.summary,
      },
    });

    return proposal;
  }

  async getProposal(proposalId: string): Promise<ChangeProposal> {
    parseSchema(idSchema, proposalId);
    const { proposals } = await this.dirs();
    const bytes = await readSafe(path.join(proposals, `${proposalId}.json`), 1024 * 1024);
    return parseSchema(changeProposalSchema, JSON.parse(bytes.toString('utf8')));
  }

  async getDecision(proposalId: string): Promise<ProposalDecision | null> {
    parseSchema(idSchema, proposalId);
    const { decisions } = await this.dirs();
    const file = path.join(decisions, `${proposalId}.json`);
    const bytes = await readSafe(file, 64 * 1024).catch((e: NodeJS.ErrnoException) =>
      e.code === 'ENOENT' ? null : Promise.reject(e)
    );
    if (!bytes) return null;
    return parseSchema(proposalDecisionSchema, JSON.parse(bytes.toString('utf8')));
  }

  /**
   * Human-in-the-loop approval: verifies the proposal is still based on the current head,
   * compiles the updated manifest & snapshot, signs a chained Ed25519 release, and grants approval.
   */
  async approveProposalAndPublish(options: {
    proposalId: string;
    approverId: string;
    approvalId: string;
    approvalReference: string;
    nextVersion: string;
    privateKey: crypto.KeyObject;
    keyId: string;
    issuer: string;
    transportRoot: string;
    policyPath: string;
    reader: BridgeReader;
    validForMs?: number;
    auditLog?: ProvenanceLog;
  }): Promise<{
    decision: ProposalDecision;
    context_version: string;
    manifest_sha256: string;
    release_sha256: string;
  }> {
    parseSchema(idSchema, options.approverId);
    const proposal = await this.getProposal(options.proposalId);

    if (options.approverId === proposal.assistant_id) {
      reject('INDEPENDENT_APPROVAL_REQUIRED');
    }

    return withPublishLock(options.transportRoot, proposal.proposal_id, async () => {
      if (await this.getDecision(proposal.proposal_id)) {
        reject('PROPOSAL_ALREADY_DECIDED');
      }

      const freshReader = await createBridgeReader({
        consumer: options.reader.consumer,
        policyPath: options.policyPath,
        stateRoot: options.reader.stateRoot,
        transport: { kind: 'local', root: options.transportRoot },
        now: options.reader.now,
      });

      const current = await freshReader.read(proposal.document_id);
      if (current.state === 'conflict') reject('CONTEXT_CONFLICT');

      // Guard against concurrent updates between submission and approval (TOCTOU).
      if (current.manifest_sha256 !== proposal.base_manifest_sha256) {
        await options.auditLog?.append({
          phase: 'proposal_conflict',
          assistant_id: proposal.assistant_id,
          document_id: proposal.document_id,
          context_version: current.context_version,
          manifest_sha256: current.manifest_sha256,
          details: {
            proposal_id: proposal.proposal_id,
            expected_base_sha256: proposal.base_manifest_sha256,
            actual_head_sha256: current.manifest_sha256,
            reason: 'BASE_HASH_CONFLICT',
          },
        });
        reject('BASE_HASH_CONFLICT');
      }

      if (!newerVersion(options.nextVersion, current.context_version)) {
        reject('VERSION_CONFLICT');
      }

      const nowMs = this.now();
      const validUntilIso = new Date(nowMs + (options.validForMs ?? 24 * 60 * 60 * 1000)).toISOString();
      const observedAtIso = new Date(nowMs).toISOString();
      const snapshotBuffer = Buffer.from(proposal.proposed_snapshot, 'utf8');
      const sourceRef = `proposals/${proposal.proposal_id}.md`;
      const sourceHash = sha256(snapshotBuffer);

      const statementMap = new Map<string, Statement>();
      for (const existing of current.manifest.statements) {
        statementMap.set(existing.id, existing);
      }

      for (const patch of proposal.patches) {
        if (patch.op === 'withdraw') {
          statementMap.delete(patch.statement_id);
          continue;
        }
        statementMap.set(patch.statement_id, {
          id: patch.statement_id,
          value: patch.value,
          source_ref: sourceRef,
          source_sha256: sourceHash,
          evidence_state: patch.evidence_state,
          observed_at: observedAtIso,
          valid_until: patch.valid_until ?? validUntilIso,
        });
      }

      const nextStatements = [...statementMap.values()];
      if (!nextStatements.length) reject('EMPTY_STATEMENTS_NOT_ALLOWED');

      // Keep only referenced sources plus the proposal source.
      const usedRefs = new Set(nextStatements.map((s) => s.source_ref));
      const nextSources = current.manifest.sources
        .filter((s) => s.ref !== sourceRef && usedRefs.has(s.ref))
        .concat({ ref: sourceRef, sha256: sourceHash });

      const pkg = preparePackage(snapshotBuffer, {
        document_id: proposal.document_id,
        context_version: options.nextVersion,
        scope: proposal.scope,
        issuer: options.issuer,
        created_at: observedAtIso,
        observed_at: observedAtIso,
        valid_until: validUntilIso,
        source_base_commit: current.manifest.source_base_commit,
        predecessor_manifest_sha256: current.manifest_sha256,
        sources: nextSources,
        statements: nextStatements,
      });

      await storePackage(path.join(options.transportRoot, 'packages'), pkg);

      const policy = parsePolicy(
        JSON.parse((await readSafe(options.policyPath)).toString('utf8'))
      );
      const authorizedConsumers = policy.consumers
        .filter(
          (c) =>
            c.enabled &&
            c.document_ids.includes(proposal.document_id) &&
            c.scopes.includes(proposal.scope)
        )
        .map((c) => c.consumer_id);

      const payload: ReleasePayload = {
        schema_version: 1,
        issuer: options.issuer,
        key_id: options.keyId,
        approval_id: options.approvalId,
        approval_reference: options.approvalReference,
        sequence: current.sequence + 1,
        predecessor_sha256: current.release_sha256,
        destination_folder_id: policy.destination_folder_id,
        approved_at: observedAtIso,
        valid_until: validUntilIso,
        authorized_consumers: authorizedConsumers,
        entries: [
          {
            document_id: proposal.document_id,
            context_version: options.nextVersion,
            manifest_sha256: pkg.manifest_sha256,
            snapshot_sha256: pkg.snapshot_sha256,
            scope: proposal.scope,
            folder_id: `pkg-${options.nextVersion.replace(/\./g, '-')}`,
            manifest_file_id: `manifest-${options.nextVersion.replace(/\./g, '-')}`,
            snapshot_file_id: `snapshot-${options.nextVersion.replace(/\./g, '-')}`,
          },
        ],
      };

      const releaseBytes = Buffer.from(
        canonical({
          payload,
          signature: signCanonicalPayload(payload, options.privateKey),
        })
      );
      const releaseSha256 = sha256(releaseBytes);
      await writeImmutable(
        path.join(options.transportRoot, 'releases', `sha256-${releaseSha256}.json`),
        releaseBytes
      );

      const updatedPolicy: Policy = {
        ...policy,
        genesis_release_sha256: policy.genesis_release_sha256 ?? releaseSha256,
        human_grants: [
          ...policy.human_grants,
          {
            approval_id: payload.approval_id,
            approval_reference: payload.approval_reference,
            issuer: payload.issuer,
            release_payload_sha256: sha256(canonical(payload)),
          },
        ],
      };

      await safePath(options.policyPath, 'file');
      const policyTmp = path.join(
        path.dirname(options.policyPath),
        `.policy-stage-${crypto.randomUUID()}`
      );
      await fs.writeFile(policyTmp, canonical(updatedPolicy), { flag: 'wx', mode: 0o600 });
      try {
        await fs.rename(policyTmp, options.policyPath);
      } finally {
        await fs.unlink(policyTmp).catch(() => undefined);
      }

      const decision: ProposalDecision = parseSchema(proposalDecisionSchema, {
        schema_version: 1,
        proposal_id: proposal.proposal_id,
        decision: 'approved',
        reviewer_id: options.approverId,
        decided_at: observedAtIso,
        reason: `Approved proposal ${proposal.proposal_id} and published v${options.nextVersion}`,
        published_context_version: options.nextVersion,
        published_manifest_sha256: pkg.manifest_sha256,
        published_release_sha256: releaseSha256,
      });

      const { decisions } = await this.dirs();
      await writeImmutable(
        path.join(decisions, `${proposal.proposal_id}.json`),
        Buffer.from(canonical(decision))
      );

      await options.auditLog?.append({
        phase: 'proposal_approved',
        assistant_id: proposal.assistant_id,
        document_id: proposal.document_id,
        context_version: options.nextVersion,
        manifest_sha256: pkg.manifest_sha256,
        details: {
          proposal_id: proposal.proposal_id,
          approver_id: options.approverId,
          release_sha256: releaseSha256,
        },
      });

      return {
        decision,
        context_version: options.nextVersion,
        manifest_sha256: pkg.manifest_sha256,
        release_sha256: releaseSha256,
      };
    });
  }

  async rejectProposal(options: {
    proposalId: string;
    reviewerId: string;
    reason: string;
    auditLog?: ProvenanceLog;
  }): Promise<ProposalDecision> {
    parseSchema(idSchema, options.reviewerId);
    const proposal = await this.getProposal(options.proposalId);

    if (options.reviewerId === proposal.assistant_id) {
      reject('INDEPENDENT_APPROVAL_REQUIRED');
    }
    if (await this.getDecision(proposal.proposal_id)) {
      reject('PROPOSAL_ALREADY_DECIDED');
    }

    const decision: ProposalDecision = parseSchema(proposalDecisionSchema, {
      schema_version: 1,
      proposal_id: proposal.proposal_id,
      decision: 'rejected',
      reviewer_id: options.reviewerId,
      decided_at: new Date(this.now()).toISOString(),
      reason: options.reason,
      published_context_version: null,
      published_manifest_sha256: null,
      published_release_sha256: null,
    });

    const { decisions } = await this.dirs();
    await writeImmutable(
      path.join(decisions, `${proposal.proposal_id}.json`),
      Buffer.from(canonical(decision))
    );

    await options.auditLog?.append({
      phase: 'proposal_rejected',
      assistant_id: proposal.assistant_id,
      document_id: proposal.document_id,
      context_version: proposal.base_context_version,
      manifest_sha256: proposal.base_manifest_sha256,
      details: {
        proposal_id: proposal.proposal_id,
        reviewer_id: options.reviewerId,
        reason: options.reason,
      },
    });

    return decision;
  }
}
