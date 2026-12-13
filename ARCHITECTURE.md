# Architecture Specification (`context-bridge-core`)

## 1. Design Principles

`context-bridge-core` separates **untrusted assistant reads/proposals** from **human-signed canonical state**:

1. **Explicit Verification Before Delivery:** Context packages and detached releases undergo SHA-256 hash checks, canonical JSON verification, Ed25519 signature checks, explicit `human_grants` matching, and time-validity validation prior to delivery.
2. **Human Release Authority:** AI assistants do not hold release-signing keys and cannot write directly to canonical snapshots. Proposed updates are submitted as Change Proposals and require an independent reviewer (`approver_id !== assistant_id`).
3. **Optimistic Concurrency with Serialized Publishing:** Proposals pin `base_manifest_sha256` and `base_context_version`. `ProposalStore.approveProposalAndPublish()` acquires an exclusive local `.publish.lock` file (`O_CREAT | O_EXCL`), reloads disk state via `createBridgeReader`, and rejects stale or competing approvals with `BASE_HASH_CONFLICT`.
4. **Data-Only Boundary:** Snapshots and proposals are evaluated by injection and PII gates and exposed through read-only MCP tools framed as untrusted data.

---

## 2. Data Model

### 2.1 Context Package (`manifest.json` + `CANONICAL_CONTEXT_SNAPSHOT.md`)

- **Manifest (`schema_version: 4`, `context_type: "project_status"`):**
  - Identifies `document_id`, monotonic semantic `context_version`, `scope`, `issuer`, `created_at`, `observed_at`, `valid_until`, `source_base_commit`, and `predecessor_manifest_sha256`.
  - Optional metadata fields `sensitivity` (`public` | `private` | `sensitive` | `restricted`) and `explicit_approval` (`boolean`) govern read-path filtering via `evaluateContextAccess()`.
  - Contains `sources[]` (relative paths + SHA-256 digests) and `statements[]` (atomic claims bound to `source_ref`, `source_sha256`, `evidence_state`, validity interval, and optional per-statement `sensitivity` / `explicit_approval`).
  - Binds `snapshot` metadata (`file: "CANONICAL_CONTEXT_SNAPSHOT.md"`, exact byte length, and `sha256`).
- **Canonical Serialization (`canonical()`):**
  - Keys are sorted recursively in lexicographical order and serialized via `JSON.stringify` with a trailing `\n`.
  - `verifyPackage()` checks exact byte equality against `canonical(manifest)` and rejects non-canonical encodings (`PACKAGE_CONTRACT_MISMATCH`).

### 2.2 Signed Detached Release & Trust Policy

- **Release Payload (`schema_version: 1`):**
  - Binds `issuer`, `key_id`, `approval_id`, `approval_reference`, contiguous `sequence`, `predecessor_sha256`, `destination_folder_id`, `approved_at`, `valid_until`, `authorized_consumers[]`, and `entries[]`.
  - Signed with Ed25519 over `Buffer.from(canonical(payload))`.
- **Policy (`policy.json`):**
  - Pins `destination_folder_id`, `genesis_release_sha256`, trusted Ed25519 SPKI public keys (`status: "active" | "revoked"` with SPKI SHA-256 `fingerprint`), explicit `human_grants` matching `release_payload_sha256`, and per-consumer `enabled`, `scopes`, and `document_ids`.

---

## 3. Verification & Conflict-Protection Flow

```mermaid
sequenceDiagram
    participant H as Human Maintainer
    participant T as LocalTransport
    participant R as BridgeReader
    participant G as PolicyGate
    participant P as ProposalStore
    participant L as ProvenanceLog

    H->>T: Store pkg v0.1.0 & signed Release #0
    R->>T: listReleases() + probe(entry) + readPackage()
    R->>R: Verify genesis, chain, Ed25519 sig, human_grant, lineage
    R->>G: evaluateContextAccess(snapshot + statements, consumer.scopes)
    G-->>R: ALLOW (sanitized) or POLICY_ACCESS_DENIED
    R-->>P: Assistant submits Proposal (assistant_id === reader.consumer, base_manifest_sha256 = v0.1.0)
    P->>L: Append proposal_submitted
    H->>P: approveProposalAndPublish() under .publish.lock -> Release #1 (v0.2.0)
    P->>L: Append proposal_approved
    Note over R,P: Competing or stale Proposal pinned to v0.1.0
    P->>R: Reload disk head -> head is v0.2.0
    P->>L: Append proposal_conflict (BASE_HASH_CONFLICT)
    P-->>R: Reject BASE_HASH_CONFLICT
```

### 3.1 Lineage, Rollback & Contradiction Checks

`BridgeReader.sync()` protects consumers against:
- **Catalog Forks & Rollbacks:** Verifies contiguous `sequence` (`0..N`), `predecessor_sha256` links, `genesis_release_sha256`, and checks that previously verified local checkpoints remain present in the catalog (`CHECKPOINT_ROLLBACK`).
- **Version Relabelling / Downgrades:** Enforces strictly increasing `context_version` (`newerVersion`) and `observed_at` timestamps across document lineage.
- **Missed Intermediate History:** When a fresh or behind consumer advances across multiple releases, intermediate packages for that document are verified sequentially; intervening releases for unrelated documents are permitted.
- **Contradictory Overlapping Statements:** `statementDelta()` flags `conflicts` whenever a statement's `value` changes while the prior validity window overlaps (`state: 'conflict'`), preserving the last verified checkpoint.
- **TOCTOU Validation Guard:** `recordUse()` re-runs `sync()` *after* host validation completes so concurrent key revocation or context updates reject stale receipts (`CONTEXT_CHANGED`).

---

## 4. Privacy & Permission Gate (Enforced on Delivery)

Implemented in [src/governance/policyGate.ts](./src/governance/policyGate.ts) and enforced uniformly inside `BridgeReader.sync()` and `BridgeReader.read()` ([src/core/reader.ts](./src/core/reader.ts)), covering CLI commands (`check`, `delta`, `read`, `resume`) and all three MCP tools (`context_bridge_check`, `context_bridge_delta`, `context_bridge_read` in [src/cli/context-bridge.ts](./src/cli/context-bridge.ts)), including `delta.added`, `delta.changed.before/after`, and `delta.withdrawn`:

1. **Scope Isolation:** Items outside the consumer's `scopes` are denied (`POLICY_ACCESS_DENIED`).
2. **Sensitivity Tiers:**
   - `restricted`: Denied on read (`RESTRICTED_NEVER_SHARED`).
   - `sensitive`: Denied unless `explicit_approval === true` (`EXPLICIT_HUMAN_APPROVAL_REQUIRED`).
   - `private`: Allowed after deterministic PII redaction (`redactPii()`).
   - `public` (default when `sensitivity` is omitted): Allowed after passing injection and scope checks.
3. **Prompt-Injection / Role Guard:** `isInstructionOrRoleInjection()` blocks payloads containing system-prompt headers, role overrides, or instruction-override directives (`ROLE_INJECTION_BLOCKED`).
4. **Staging Guard:** `assertDraftSafeForStaging()` rejects drafts containing local user home paths, email addresses, private key headers, or bearer/API tokens (`SENSITIVE_DRAFT`).

---

## 5. Hash-Chained Provenance Audit Log & CLI/MCP Integration

Implemented in [src/audit/provenanceLog.ts](./src/audit/provenanceLog.ts) and wired into [src/cli/context-bridge.ts](./src/cli/context-bridge.ts):

- Stores each event as an immutable file `<8-digit-sequence>-<sha256>.json` inside a `0700`-permission private directory.
- Links `predecessor_sha256` to the SHA-256 digest of the preceding canonical JSON entry.
- Writes use `writeImmutable()`, `fsync` on file and directory, and immediate readback byte verification.
- `verifyChain()` replays sequence `0..N-1` and fails on byte modifications, gaps, or hash mismatches.
- **CLI / MCP Audit Mode:** When `--audit-dir <path>` (or `CONTEXT_BRIDGE_AUDIT_DIR`) is provided, the CLI and MCP stdio server verify the chain on startup and before emitting responses. If the directory is world/group-readable (`!= 0700`), symlinked, or hash-corrupted, execution fails closed without returning context data. When omitted, the CLI operates without an audit directory using only consumer checkpoint state.

---

## 6. Filesystem Safety

Implemented in [src/core/fsSafe.ts](./src/core/fsSafe.ts):

- **Symlink & Hardlink Defense:** `safePath()` walks each path segment with `lstat()` and rejects symlinks, non-normalized paths, NUL bytes, and files with `nlink !== 1`.
- **O_NOFOLLOW Reads:** `readSafe()` opens files with `O_RDONLY | O_NOFOLLOW` and enforces bounded byte limits.
- **Immutable Writes:** `writeImmutable()` and `storePackage()` stage exclusively (`O_CREAT | O_EXCL`, mode `0600`) and fail with `IMMUTABLE_COLLISION` if an existing path holds different bytes.
- **Exclusive Publish Lock:** `ProposalStore` serializes `approveProposalAndPublish()` using `.publish.lock` (`O_CREAT | O_EXCL`, mode `0600`) so parallel approvals cannot fork release sequence numbers.

---

## 7. Trust Boundaries & Threat Model

### (a) Enforced by `context-bridge-core`

- **Cryptographic Integrity & Chain Continuity:** Rejects tampered manifests, tampered snapshots, invalid Ed25519 signatures, revoked keys, missing `human_grants`, catalog forks, rollbacks, and version downgrades.
- **Write-Path Conflict & Identity Isolation:** Binds `submitProposal()` `assistant_id` strictly to `reader.consumer` (`ASSISTANT_IDENTITY_MISMATCH`), rejects self-approval (`approverId === assistant_id`), and serializes publication under `.publish.lock` with `BASE_HASH_CONFLICT` checks.
- **Read-Path & Delta Policy Filtering & Fail-Closed Audit:** Evaluates `BridgeReader.sync()`, `BridgeReader.read()`, `BridgeReader.resume()`, CLI outputs, and all MCP tools (`context_bridge_check`, `context_bridge_delta`, `context_bridge_read`) through `evaluateContextAccess()` (including `delta` statements), and blocks CLI/MCP output when a configured `--audit-dir` fails permissions or chain verification.
- **Local Path & Link Safety:** Rejects symlinks, hardlinks (`nlink !== 1`), path traversal, and oversized reads on local state/transport paths.

### (b) Host & Operator Responsibilities

- **Private Key Custody:** The Ed25519 signing key belongs exclusively to the human maintainer's trusted host environment and must remain separate from assistant-accessible directories and `policy.json`.
- **Policy Authoring & Host Clock:** The operator owns `policy.json` (`0600`), consumer scope assignments, `human_grants`, and a monotonic host clock for validity-window enforcement.
- **Process & OS Isolation:** Running untrusted AI assistants under separate OS users/sandboxes is the host's responsibility; `context-bridge-core` enforces file permissions (`0700`/`0600`) and consumer identity checks within its API/CLI boundaries, not OS-level kernel sandboxing.
- **Enabling Audit Mode:** Operators requiring mandatory CLI/MCP provenance logging must pass `--audit-dir` or set `CONTEXT_BRIDGE_AUDIT_DIR`.

### (c) Explicitly Out of Scope (Non-Goals)

- **Compromised Host Root / Kernel Attacker:** An attacker with full write access to the human maintainer's private signing key and `policy.json` can mint new valid releases.
- **Semantic Truth of Human-Approved Content:** Ed25519 signatures and `human_grants` prove provenance and human authorization, not factual correctness of prose claims.
- **Cloud Transport Security & OAuth:** Remote storage authentication, TLS pinning, and provider API pagination belong to external `Transport` implementations outside this core package.
- **Availability / DoS Under Shared Disk Exhaustion:** Malicious local processes holding or deleting arbitrary host files outside `context-bridge-core` controls can trigger fail-closed denials (`UNSAFE_PATH`, `PUBLISH_LOCK_TIMEOUT`) rather than silent corruption.
