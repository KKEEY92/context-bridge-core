import path from 'node:path';
import { z } from 'zod';
import type { ProvenanceLog } from '../audit/provenanceLog.js';
import { canonical, sha256 } from '../core/crypto.js';
import { reject } from '../core/errors.js';
import { ensureDirectory, readSafe, writeImmutable } from '../core/fsSafe.js';
import type { BridgeReader } from '../core/reader.js';
import { hashSchema, idSchema, parseSchema, timestampSchema, versionSchema } from '../core/schemas.js';

const startedSchema = z
  .object({
    schema_version: z.literal(1),
    document_id: idSchema,
    task_id: idSchema,
    consumer_id: idSchema,
    context_version: versionSchema,
    manifest_sha256: hashSchema,
    started_at: timestampSchema,
  })
  .strict();

export const handoffPayloadSchema = z
  .object({
    task_summary: z.string().min(1).max(1000),
    artifacts: z.array(z.string().min(1).max(240)).max(50),
    next_step: z.string().min(1).max(300),
    source_refs: z.array(idSchema).min(1).max(200),
  })
  .strict();

const completedSchema = z
  .object({
    started: startedSchema,
    result: handoffPayloadSchema,
    result_sha256: hashSchema,
    verified_at: timestampSchema,
  })
  .strict();

export type HandoffStarted = z.infer<typeof startedSchema>;
export type HandoffPayload = z.infer<typeof handoffPayloadSchema>;
export type HandoffCompleted = z.infer<typeof completedSchema>;

async function optionalRecord<T>(file: string, schema: z.ZodType<T>): Promise<T | null> {
  const bytes = await readSafe(file, 64 * 1024).catch((e: NodeJS.ErrnoException) =>
    e.code === 'ENOENT' ? null : Promise.reject(e)
  );
  if (!bytes) return null;
  try {
    return schema.parse(JSON.parse(bytes.toString('utf8')));
  } catch {
    return reject('INVALID_HANDOFF_RECORD');
  }
}

/**
 * Coordinates structured, restart-safe handoffs for an assistant pinned to a
 * specific signed snapshot version. Detects stale context before completion.
 */
export class BridgeHandoff {
  constructor(
    private readonly reader: BridgeReader,
    private readonly stateRoot: string,
    private readonly now: () => number = Date.now,
    private readonly auditLog?: ProvenanceLog
  ) {}

  private paths(document: string, task: string) {
    parseSchema(idSchema, document);
    parseSchema(idSchema, task);
    const dir = path.join(this.stateRoot, sha256(canonical([document, task])));
    return {
      dir,
      start: path.join(dir, 'started.json'),
      result: path.join(dir, 'result.json'),
    };
  }

  private async currentContext(document: string) {
    const current = await this.reader.read(document);
    if (current.state === 'conflict') reject('CONTEXT_CONFLICT');
    return current;
  }

  async start(document: string, task: string): Promise<HandoffStarted> {
    const files = this.paths(document, task);
    const current = await this.currentContext(document);
    await ensureDirectory(this.stateRoot);
    await ensureDirectory(files.dir);

    if (await optionalRecord(files.start, startedSchema)) {
      reject('HANDOFF_ALREADY_STARTED');
    }

    const started: HandoffStarted = {
      schema_version: 1,
      document_id: document,
      task_id: task,
      consumer_id: this.reader.consumer,
      context_version: current.context_version,
      manifest_sha256: current.manifest_sha256,
      started_at: new Date(this.now()).toISOString(),
    };

    await writeImmutable(files.start, Buffer.from(canonical(started)));
    await this.auditLog?.append({
      phase: 'read',
      assistant_id: this.reader.consumer,
      document_id: document,
      context_version: current.context_version,
      manifest_sha256: current.manifest_sha256,
      details: { task_id: task, action: 'handoff_started' },
    });
    return started;
  }

  async inspect(document: string, task: string) {
    const files = this.paths(document, task);
    const current = await this.currentContext(document);
    const started = await optionalRecord(files.start, startedSchema);
    if (!started) return { state: 'missing' as const };
    if (started.document_id !== document || started.task_id !== task) {
      reject('INVALID_HANDOFF_RECORD');
    }
    const completed = await optionalRecord(files.result, completedSchema);
    if (
      completed &&
      (canonical(completed.started) !== canonical(started) ||
        completed.result_sha256 !== sha256(canonical(completed.result)))
    ) {
      reject('INVALID_HANDOFF_RECORD');
    }
    if (
      started.manifest_sha256 !== current.manifest_sha256 ||
      started.context_version !== current.context_version
    ) {
      return {
        state: 'stale' as const,
        started,
        current_version: current.context_version,
      };
    }
    return completed
      ? { state: 'completed' as const, ...completed }
      : { state: 'unfinished' as const, started };
  }

  async complete(
    document: string,
    task: string,
    payload: HandoffPayload
  ): Promise<{ state: 'completed' } & HandoffCompleted> {
    const files = this.paths(document, task);
    const state = await this.inspect(document, task);
    if (state.state === 'missing') reject('HANDOFF_NOT_STARTED');
    if (state.started.consumer_id !== this.reader.consumer) {
      reject('HANDOFF_CONSUMER_MISMATCH');
    }
    if (state.state === 'stale') reject('CONTEXT_CHANGED');
    if (state.state === 'completed') return state;

    const validatedPayload = parseSchema(handoffPayloadSchema, payload);
    if (new Set(validatedPayload.source_refs).size !== validatedPayload.source_refs.length) {
      reject('USAGE_NOT_VERIFIED');
    }

    const current = await this.currentContext(document);
    if (current.manifest_sha256 !== state.started.manifest_sha256) {
      reject('CONTEXT_CHANGED');
    }
    if (
      validatedPayload.source_refs.some(
        (ref) => !current.manifest.statements.some((s) => s.id === ref)
      )
    ) {
      reject('USAGE_NOT_VERIFIED');
    }

    const serialized = canonical(validatedPayload);
    const receipt = await this.reader.recordUse(
      document,
      task,
      serialized,
      validatedPayload.source_refs,
      state.started.manifest_sha256,
      (candidate) => candidate === serialized
    );

    const completed: HandoffCompleted = {
      started: state.started,
      result: validatedPayload,
      result_sha256: receipt.result_sha256,
      verified_at: receipt.verified_at,
    };

    await writeImmutable(files.result, Buffer.from(canonical(completed)));
    await this.auditLog?.append({
      phase: 'usage_recorded',
      assistant_id: this.reader.consumer,
      document_id: document,
      context_version: state.started.context_version,
      manifest_sha256: state.started.manifest_sha256,
      details: {
        task_id: task,
        result_sha256: receipt.result_sha256,
        next_step: validatedPayload.next_step,
      },
    });
    return { state: 'completed' as const, ...completed };
  }
}
