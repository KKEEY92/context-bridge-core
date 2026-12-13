export { BridgeError, reject } from './core/errors.js';
export {
  canonical,
  keyFingerprint,
  sha256,
  signCanonicalPayload,
  verifyCanonicalSignature,
} from './core/crypto.js';
export { ensureDirectory, readSafe, safePath, writeImmutable } from './core/fsSafe.js';
export {
  checkpointSchema,
  entrySchema,
  evidenceStateSchema,
  grantSchema,
  hashSchema,
  idSchema,
  manifestSchema,
  parsePolicy,
  parseSchema,
  policySchema,
  releasePayloadSchema,
  releaseSchema,
  sensitivitySchema,
  sourceSchema,
  statementSchema,
  timestampSchema,
  usageSchema,
  versionSchema,
  type BridgeEvent,
  type Checkpoint,
  type Entry,
  type Manifest,
  type Policy,
  type Release,
  type ReleasePayload,
  type SourceRef,
  type Statement,
  type UsageReceipt,
} from './core/schemas.js';
export { LocalTransport, type Transport } from './core/transport.js';
export {
  newerVersion,
  preparePackage,
  statementDelta,
  storePackage,
  validateManifest,
  verifyLegacyPair,
  verifyPackage,
  verifyRelease,
  type Package,
  type StatementDelta,
} from './core/package.js';
export { BridgeReader, type ReadResult, type SyncResult } from './core/reader.js';

export {
  assertDraftSafeForStaging,
  evaluateContextAccess,
  isInstructionOrRoleInjection,
  redactPii,
  type ContextAccessDecision,
  type ContextItem,
  type SanitizedContextItem,
  type SensitivityLevel,
} from './governance/policyGate.js';
export { createBridgeReader, inspectBridgePolicy, type BridgeHostOptions } from './governance/host.js';
export {
  ProposalStore,
  changeProposalInputSchema,
  changeProposalSchema,
  proposalDecisionSchema,
  statementPatchSchema,
  type ChangeProposal,
  type ChangeProposalInput,
  type ProposalDecision,
  type StatementPatch,
} from './governance/proposals.js';

export {
  ProvenanceLog,
  auditEntrySchema,
  auditPhaseSchema,
  type AppendAuditInput,
  type AuditEntry,
  type AuditPhase,
  type ChainVerificationResult,
} from './audit/provenanceLog.js';
export {
  BridgeHandoff,
  handoffPayloadSchema,
  type HandoffCompleted,
  type HandoffPayload,
  type HandoffStarted,
} from './handoff/handoff.js';
