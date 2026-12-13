import { z } from 'zod';
import { reject } from './errors.js';

export const hashSchema = z.string().regex(/^[a-f0-9]{64}$/);
export const idSchema = z.string().regex(/^[a-z0-9][a-z0-9._-]{0,119}$/);
export const versionSchema = z
  .string()
  .regex(/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/)
  .refine((v) => v.split('.').every((s) => Number.isSafeInteger(Number(s))));
export const timestampSchema = z.string().datetime({ offset: true });
export const relativePathSchema = z
  .string()
  .min(1)
  .max(240)
  .regex(/^[a-zA-Z0-9_./-]+$/)
  .refine((s) => !s.startsWith('/') && !s.split('/').includes('..'));
export const fileIdSchema = z.string().regex(/^[a-zA-Z0-9_-]{1,160}$/);
export const evidenceStateSchema = z.enum([
  'VERIFIED',
  'DOCUMENTED',
  'PARTIAL',
  'MISSING',
  'UNKNOWN',
]);
export const sensitivitySchema = z.enum(['public', 'private', 'sensitive', 'restricted']);

export const statementSchema = z
  .object({
    id: idSchema,
    value: z.string().min(1).max(2000),
    source_ref: relativePathSchema,
    source_sha256: hashSchema,
    evidence_state: evidenceStateSchema,
    observed_at: timestampSchema,
    valid_until: timestampSchema.nullable(),
    sensitivity: sensitivitySchema.optional(),
    explicit_approval: z.boolean().optional(),
  })
  .strict();

export const sourceSchema = z
  .object({
    ref: relativePathSchema,
    sha256: hashSchema,
  })
  .strict();

export const manifestSchema = z
  .object({
    schema_version: z.literal(4),
    context_type: z.literal('project_status'),
    document_id: idSchema,
    context_version: versionSchema,
    scope: idSchema,
    issuer: idSchema,
    created_at: timestampSchema,
    observed_at: timestampSchema,
    valid_until: timestampSchema,
    source_base_commit: z.string().regex(/^[a-f0-9]{40}$/),
    predecessor_manifest_sha256: hashSchema.nullable(),
    approval: z.literal('requires_detached_release'),
    sources: z.array(sourceSchema).min(1).max(100),
    statements: z.array(statementSchema).min(1).max(200),
    snapshot: z
      .object({
        file: z.literal('CANONICAL_CONTEXT_SNAPSHOT.md'),
        sha256: hashSchema,
        bytes: z.number().int().positive().max(1024 * 1024),
      })
      .strict(),
    sensitivity: sensitivitySchema.optional(),
    explicit_approval: z.boolean().optional(),
  })
  .strict();

export type Manifest = z.infer<typeof manifestSchema>;
export type Statement = z.infer<typeof statementSchema>;
export type SourceRef = z.infer<typeof sourceSchema>;

export const entrySchema = z
  .object({
    document_id: idSchema,
    context_version: versionSchema,
    manifest_sha256: hashSchema,
    snapshot_sha256: hashSchema,
    scope: idSchema,
    folder_id: fileIdSchema,
    manifest_file_id: fileIdSchema,
    snapshot_file_id: fileIdSchema,
  })
  .strict();

export const releasePayloadSchema = z
  .object({
    schema_version: z.literal(1),
    issuer: idSchema,
    key_id: idSchema,
    approval_id: idSchema,
    approval_reference: z.string().min(1).max(240),
    sequence: z.number().int().nonnegative(),
    predecessor_sha256: hashSchema.nullable(),
    destination_folder_id: fileIdSchema,
    approved_at: timestampSchema,
    valid_until: timestampSchema,
    authorized_consumers: z.array(idSchema).min(1).max(100),
    entries: z.array(entrySchema).min(1).max(100),
  })
  .strict();

export const releaseSchema = z
  .object({
    payload: releasePayloadSchema,
    signature: z.string().regex(/^[A-Za-z0-9+/]{86}==$/),
  })
  .strict();

export type ReleasePayload = z.infer<typeof releasePayloadSchema>;
export type Release = z.infer<typeof releaseSchema>;
export type Entry = z.infer<typeof entrySchema>;

export const grantSchema = z
  .object({
    approval_id: idSchema,
    approval_reference: z.string().min(1).max(240),
    issuer: idSchema,
    release_payload_sha256: hashSchema,
  })
  .strict();

export const policySchema = z
  .object({
    schema_version: z.literal(1),
    destination_folder_id: fileIdSchema,
    genesis_release_sha256: hashSchema.nullable(),
    legacy_manifest_sha256: z.array(hashSchema),
    keys: z.array(
      z
        .object({
          key_id: idSchema,
          issuer: idSchema,
          public_key_pem: z.string().max(4096),
          fingerprint: hashSchema,
          status: z.enum(['active', 'revoked']),
        })
        .strict()
    ),
    human_grants: z.array(grantSchema),
    consumers: z.array(
      z
        .object({
          consumer_id: idSchema,
          enabled: z.boolean(),
          scopes: z.array(idSchema),
          document_ids: z.array(idSchema),
        })
        .strict()
    ),
  })
  .strict();

export type Policy = z.infer<typeof policySchema>;

export const checkpointSchema = z
  .object({
    sequence: z.number().int().nonnegative(),
    release_sha256: hashSchema,
    manifest_sha256: hashSchema,
    snapshot_sha256: hashSchema,
    context_version: versionSchema,
  })
  .strict();

export type Checkpoint = z.infer<typeof checkpointSchema>;

export const usageSchema = z
  .object({
    schema_version: z.literal(1),
    consumer_id: idSchema,
    document_id: idSchema,
    task_id: idSchema,
    sequence: z.number().int().nonnegative(),
    release_sha256: hashSchema,
    manifest_sha256: hashSchema,
    context_version: versionSchema,
    result_sha256: hashSchema,
    used_statement_ids: z.array(idSchema).min(1),
    verified_at: timestampSchema,
    evidence: z.literal('host_validated_local'),
  })
  .strict();

export type UsageReceipt = z.infer<typeof usageSchema>;

export type BridgeEvent = {
  kind: 'verified' | 'read' | 'used' | 'validated';
  consumer_id: string;
  document_id: string;
  context_version: string;
  manifest_sha256: string;
  release_sha256: string;
  occurred_at: string;
  receipt_id?: string;
  result_sha256?: string;
  statement_ids?: string[];
};

export function parseSchema<T>(schema: z.ZodType<T>, value: unknown): T {
  const result = schema.safeParse(value);
  return result.success ? result.data : reject('INVALID_SCHEMA');
}

export const parsePolicy = (value: unknown): Policy => parseSchema(policySchema, value);
