# context-bridge-core

**An open protocol and local reference implementation for cryptographically signed, versioned project context shared across independent AI assistants.**

`context-bridge-core` provides a vendor-neutral local coordination layer (part of the open KKI multi-assistant architecture) so specialized AI assistants can read verified project context and propose structured updates without cloud memory lock-in and without requiring manual copy-pasting between tools.

---

## Problem Statement & Motivation

Using multiple AI assistants (coding agents, architecture reviewers, release tools) on the same project creates two recurring failure modes:

1. **Vendor Memory Lock-In:** Context accumulated inside one assistant remains isolated in proprietary cloud state or tool-specific formats.
2. **Uncontrolled Shared Files:** Pointing multiple assistants at an unguarded shared directory risks silent overwrites, stale reads, propagation of untrusted instructions embedded in data, and accidental exposure of sensitive notes.

`context-bridge-core` addresses these problems with four verifiable mechanisms:

- **Signed Versioned Snapshots:** Context packages (`manifest.json` + `CANONICAL_CONTEXT_SNAPSHOT.md`) are bound by SHA-256 digests, strictly monotonic semantic versions, and detached Ed25519 signatures matched against an explicit `human_grants` record.
- **SHA-256 Base-Hash Conflict Protection:** Assistants cannot overwrite canonical snapshots directly. Updates are submitted as structured Change Proposals pinned to `base_manifest_sha256` and serialized under an exclusive local publish lock; stale or racing proposals fail with `BASE_HASH_CONFLICT`.
- **Privacy & Permission Gate:** `BridgeReader.sync()`, `BridgeReader.read()`, `BridgeReader.resume()`, CLI (`check`, `delta`, `read`, `resume`), and all three MCP tools (`context_bridge_check`, `context_bridge_delta`, `context_bridge_read`) enforce `evaluateContextAccess()` across snapshots, manifests, and deltas (`added`, `changed.before/after`, `withdrawn`)—filtering by assistant scope, sensitivity tier (`public`, `private`, `sensitive`, `restricted`), PII redaction, and role/prompt-injection checks.
- **Hash-Chained Provenance Audit Log:** `ProvenanceLog` records check-ins, reads, policy denials, proposals, conflicts, approvals, and usage receipts in an append-only, SHA-256-chained directory (`0700` permissions). When `--audit-dir` or `CONTEXT_BRIDGE_AUDIT_DIR` is configured in the CLI or MCP server, audit chain verification and writes are fail-closed before context output is emitted.

---

## Architecture Overview

```mermaid
flowchart LR
    H["Human Maintainer (Ed25519 Key + Grants)"] -->|"Approves & Signs Release"| T["LocalTransport (releases/ & packages/)"]
    T -->|"Verify Chain, Signature & Probe"| R["BridgeReader (Checkpoints + Policy Gate)"]
    G["Privacy & Permission Gate"] -->|"Scope, Sensitivity & PII Redaction"| R
    R -->|"Sanitized Read-Only Context & Delta"| A["Assistant A (Scope: architecture)"]
    R -->|"Sanitized Read-Only Context & Delta"| B["Assistant B (Scopes: architecture, release)"]
    A -->|"Change Proposal (base_manifest_sha256)"| P["ProposalStore (Identity Binding + Publish Lock)"]
    B -->|"Change Proposal (base_manifest_sha256)"| P
    P -->|"Pending Review / BASE_HASH_CONFLICT"| H
    R -->|"Verified Read & Usage Events"| L["ProvenanceLog (Optional Fail-Closed Audit)"]
    P -->|"Proposal & Conflict Events"| L
```

See [ARCHITECTURE.md](./ARCHITECTURE.md) for the technical specification, trust boundaries, and threat model.

---

## Open-Core Scope Boundary

This repository contains the self-contained protocol, governance, audit, and CLI/MCP core. Cloud-provider integrations and visual exploration UIs are decoupled:

| Included in `context-bridge-core` | Kept Private / External Extensions |
| :--- | :--- |
| Canonical JSON serialization, SHA-256 hashing & Ed25519 release verification | Proprietary cloud sync transports (e.g. OAuth-backed remote storage adapters) |
| Genesis trust anchor, lineage verification, rollback/fork & conflict detection | Personal vault importers, local LLM orchestration & automated learning pipelines |
| Enforced Privacy & Permission Gate (`evaluateContextAccess`) on read/MCP delivery | User-specific workspace rules, private domain connectors & production credentials |
| Human-governed `ProposalStore` with identity binding, `.publish.lock` & `BASE_HASH_CONFLICT` | Interactive desktop/web graph exploration UI (`context-nexus-core`) |
| Hash-chained `ProvenanceLog`, `BridgeHandoff`, CLI & read-only MCP stdio server | Organization-specific deployment wrappers & telemetry dashboards |
| Synthetic two-assistant handoff demo & offline test suite | Real user datasets and private operational runbooks |

---

## Quickstart (< 3 Minutes)

**Prerequisites:** Node.js `>= 22.0.0` and `npm >= 10`.

```bash
# 1. Install dependencies
npm install

# 2. Run the synthetic two-assistant handoff demo
npm run demo
```

The demo provisions an isolated temporary directory, creates an ephemeral in-memory Ed25519 key, runs **Assistant A** and **Assistant B** on the fictional `meridian-cli` project, demonstrates a privacy-gate denial, triggers a deterministic `BASE_HASH_CONFLICT` on a stale proposal, approves updates through `v0.3.0`, checks at runtime that zero private key material was written to disk, and verifies the hash-chained audit log.

For machine-readable JSON output:

```bash
npm run demo -- --json
```

---

## Verification & CLI Usage

All checks run locally against synthetic fixtures without external network requests:

```bash
# Typecheck strict TypeScript sources and tests
npm run typecheck

# Run the complete synthetic test suite
npm test

# Compile TypeScript build output
npm run build
```

Inspect configuration readiness with the `doctor` subcommand:

```bash
npm run cli -- doctor --consumer assistant-a --policy "$PWD/config/policy.example.json"
```

### Fail-Closed Audit Mode (CLI & MCP)

The CLI (`check`, `read`, `delta`, `resume`, `serve`) accepts `--audit-dir <absolute-path>` (or `CONTEXT_BRIDGE_AUDIT_DIR`):

- **Configured (`--audit-dir` or `CONTEXT_BRIDGE_AUDIT_DIR` set):** The CLI/MCP server validates directory ownership and `0700` permissions, verifies the existing `ProvenanceLog` hash chain on startup and before reads, and refuses to return context bytes if the audit log is unreadable, insecure, or tampered.
- **Unconfigured:** Commands operate in stateless read-only mode using the consumer's `state/` checkpoints without writing a `ProvenanceLog` directory.

---

## Ecosystem

`context-bridge-core` is the **protocol and governance layer** of the open KKI context architecture:

- **`context-bridge-core` (this repository):** Signed context snapshots, SHA-256 conflict protection, privacy & permission gates, human-approved change proposals, provenance audit logging, and read-only MCP access.
- **`context-nexus-core` (planned companion open-core module):** Visual knowledge graph and exploration layer that sits on top of verified context packages without altering protocol trust boundaries.

---

## Roadmap

- **v0.1.x:** Core protocol, enforced read-path privacy gate, proposal identity binding & publish lock, provenance log, synthetic two-assistant demo, read-only MCP stdio server.
- **v0.2.x:** Multi-document release bundles, external `Transport` adapter SDK, and detached hardware/OS keychain signing helpers.
- **v0.3.x:** Protocol interoperability suite with `context-nexus-core`.

---

## Security & Contributing

- Security model and disclosure instructions: [SECURITY.md](./SECURITY.md)
- Contribution guidelines: [CONTRIBUTING.md](./CONTRIBUTING.md)

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE).
