import crypto from 'node:crypto';
import { constants } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import { canonical, sha256 } from '../core/crypto.js';
import { reject } from '../core/errors.js';
import { ensureDirectory, readSafe, safePath, writeImmutable } from '../core/fsSafe.js';
import { hashSchema, idSchema, parseSchema, timestampSchema, versionSchema } from '../core/schemas.js';

export const auditPhaseSchema = z.enum([
  'check_in',
  'read',
  'usage_recorded',
  'proposal_submitted',
  'proposal_conflict',
  'proposal_approved',
  'proposal_rejected',
  'policy_denied',
  'check_out',
]);

export type AuditPhase = z.infer<typeof auditPhaseSchema>;

export const auditEntrySchema = z
  .object({
    schema_version: z.literal(1),
    sequence: z.number().int().nonnegative(),
    predecessor_sha256: hashSchema.nullable(),
    event_id: z.string().uuid(),
    timestamp: timestampSchema,
    phase: auditPhaseSchema,
    assistant_id: idSchema,
    document_id: idSchema,
    context_version: versionSchema.nullable(),
    manifest_sha256: hashSchema.nullable(),
    details: z.record(z.string(), z.union([z.string(), z.number(), z.boolean(), z.null()])),
  })
  .strict();

export type AuditEntry = z.infer<typeof auditEntrySchema>;

export type AppendAuditInput = {
  phase: AuditPhase;
  assistant_id: string;
  document_id: string;
  context_version?: string | null;
  manifest_sha256?: string | null;
  details?: Record<string, string | number | boolean | null>;
  event_id?: string;
};

export type ChainVerificationResult =
  | {
      valid: true;
      count: number;
      head_sha256: string | null;
      entries: { sha256: string; entry: AuditEntry }[];
    }
  | {
      valid: false;
      error: string;
      failed_sequence: number;
    };

const ENTRY_FILE_RE = /^(\d{8})-([a-f0-9]{64})\.json$/;

async function verifyPrivateDirectory(dir: string): Promise<void> {
  await safePath(dir, 'directory');
  const info = await fs.stat(dir);
  if ((info.mode & 0o077) !== 0 || (process.getuid && info.uid !== process.getuid())) {
    reject('PRIVATE_LOG_REQUIRED');
  }
}

/**
 * Append-only, hash-chained local provenance and audit journal.
 * Every record is stored immutably, fsynced, and verified by readback.
 */
export class ProvenanceLog {
  constructor(
    readonly root: string,
    readonly now: () => number = Date.now
  ) {}

  async init(): Promise<void> {
    await ensureDirectory(this.root);
    await verifyPrivateDirectory(this.root);
  }

  private async listEntryFiles(): Promise<string[]> {
    await this.init();
    const names = (await fs.readdir(this.root)).sort();
    return names.filter((name) => !name.startsWith('.'));
  }

  async append(input: AppendAuditInput): Promise<{ sha256: string; entry: AuditEntry }> {
    await this.init();
    const files = await this.listEntryFiles();

    let predecessorSha256: string | null = null;
    if (files.length > 0) {
      const lastFile = files.at(-1)!;
      const match = ENTRY_FILE_RE.exec(lastFile);
      if (!match || Number(match[1]) !== files.length - 1) {
        reject('AUDIT_CHAIN_CORRUPTED');
      }
      const lastBytes = await readSafe(path.join(this.root, lastFile), 64 * 1024);
      const lastHash = sha256(lastBytes);
      if (lastHash !== match[2]) reject('AUDIT_CHAIN_CORRUPTED');
      predecessorSha256 = lastHash;
    }

    const entry = parseSchema(auditEntrySchema, {
      schema_version: 1,
      sequence: files.length,
      predecessor_sha256: predecessorSha256,
      event_id: input.event_id ?? crypto.randomUUID(),
      timestamp: new Date(this.now()).toISOString(),
      phase: input.phase,
      assistant_id: input.assistant_id,
      document_id: input.document_id,
      context_version: input.context_version ?? null,
      manifest_sha256: input.manifest_sha256 ?? null,
      details: input.details ?? {},
    });

    const bytes = Buffer.from(canonical(entry));
    const entryHash = sha256(bytes);
    const filename = `${String(entry.sequence).padStart(8, '0')}-${entryHash}.json`;
    const filePath = path.join(this.root, filename);

    await writeImmutable(filePath, bytes);
    for (const target of [filePath, this.root]) {
      const handle = await fs.open(target, constants.O_RDONLY | constants.O_NOFOLLOW);
      try {
        await handle.sync();
      } finally {
        await handle.close();
      }
    }
    if (!(await readSafe(filePath, 64 * 1024)).equals(bytes)) {
      reject('AUDIT_READBACK_FAILED');
    }
    return { sha256: entryHash, entry };
  }

  /**
   * Replays the full log from sequence 0 and verifies canonical bytes, filenames,
   * contiguous sequence numbers, and unbroken predecessor hashes.
   */
  async verifyChain(): Promise<ChainVerificationResult> {
    let files: string[];
    try {
      files = await this.listEntryFiles();
    } catch (e) {
      return {
        valid: false,
        error: e instanceof Error ? e.message : 'AUDIT_DIRECTORY_INVALID',
        failed_sequence: 0,
      };
    }

    const entries: { sha256: string; entry: AuditEntry }[] = [];
    let expectedPredecessor: string | null = null;

    for (let i = 0; i < files.length; i++) {
      const name = files[i];
      const match = ENTRY_FILE_RE.exec(name);
      if (!match || Number(match[1]) !== i) {
        return { valid: false, error: 'INVALID_AUDIT_SEQUENCE', failed_sequence: i };
      }
      try {
        const bytes = await readSafe(path.join(this.root, name), 64 * 1024);
        const hash = sha256(bytes);
        if (hash !== match[2]) {
          return { valid: false, error: 'AUDIT_HASH_MISMATCH', failed_sequence: i };
        }
        const parsed = auditEntrySchema.parse(JSON.parse(bytes.toString('utf8')));
        if (
          bytes.toString('utf8') !== canonical(parsed) ||
          parsed.sequence !== i ||
          parsed.predecessor_sha256 !== expectedPredecessor
        ) {
          return { valid: false, error: 'AUDIT_CHAIN_MISMATCH', failed_sequence: i };
        }
        entries.push({ sha256: hash, entry: parsed });
        expectedPredecessor = hash;
      } catch {
        return { valid: false, error: 'AUDIT_ENTRY_TAMPERED', failed_sequence: i };
      }
    }

    return {
      valid: true,
      count: entries.length,
      head_sha256: expectedPredecessor,
      entries,
    };
  }

  /**
   * Produces a structured summary of observed reads, proposals, conflicts, approvals,
   * and policy denials per assistant.
   */
  async summary(): Promise<{
    chain_valid: boolean;
    total_events: number;
    by_assistant: Record<
      string,
      {
        reads: { context_version: string | null; manifest_sha256: string | null; timestamp: string }[];
        proposals_submitted: number;
        conflicts: number;
        approvals: number;
        policy_denials: number;
      }
    >;
  }> {
    const verification = await this.verifyChain();
    if (!verification.valid) {
      reject(verification.error);
    }
    const byAssistant: Record<
      string,
      {
        reads: { context_version: string | null; manifest_sha256: string | null; timestamp: string }[];
        proposals_submitted: number;
        conflicts: number;
        approvals: number;
        policy_denials: number;
      }
    > = {};

    const ensure = (id: string) => {
      if (!byAssistant[id]) {
        byAssistant[id] = {
          reads: [],
          proposals_submitted: 0,
          conflicts: 0,
          approvals: 0,
          policy_denials: 0,
        };
      }
      return byAssistant[id];
    };

    for (const { entry } of verification.entries) {
      const bucket = ensure(entry.assistant_id);
      if (entry.phase === 'read') {
        bucket.reads.push({
          context_version: entry.context_version,
          manifest_sha256: entry.manifest_sha256,
          timestamp: entry.timestamp,
        });
      } else if (entry.phase === 'proposal_submitted') {
        bucket.proposals_submitted += 1;
      } else if (entry.phase === 'proposal_conflict') {
        bucket.conflicts += 1;
      } else if (entry.phase === 'proposal_approved') {
        bucket.approvals += 1;
      } else if (entry.phase === 'policy_denied') {
        bucket.policy_denials += 1;
      }
    }

    return {
      chain_valid: true,
      total_events: verification.count,
      by_assistant: byAssistant,
    };
  }
}
