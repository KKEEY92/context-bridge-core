# Two-Assistant Synthetic Handoff Demo

This example runs a self-contained local collaboration cycle on a fictional open-source CLI project (`meridian-cli`):

1. **Signed Genesis Snapshot (`v0.1.0`):** A human maintainer signs and publishes an initial project context package using an ephemeral in-memory Ed25519 key.
2. **Privacy & Permission Gate:** Before sharing slices with `assistant-a`, `evaluateContextAccess()` blocks `restricted` items and unauthorized scopes (`release`) while redacting PII (synthetic RFC 5737 IPv4 `192.0.2.42` and `example.com` email).
3. **Assistant A Handoff & Proposal:** `assistant-a` verifies `v0.1.0`, records a handoff usage receipt, and submits Change Proposal `prop-arch-001` pinned to `v0.1.0`'s `manifest_sha256`.
4. **Human Approval (`v0.2.0`):** The human maintainer reviews and approves `prop-arch-001`, publishing a chained signed release (`v0.2.0`).
5. **Deterministic Conflict Guard (`BASE_HASH_CONFLICT`):** `assistant-b` attempts to submit a proposal using its stale `v0.1.0` hash. `ProposalStore` rejects the write with `BASE_HASH_CONFLICT` and appends the conflict event to the provenance audit log.
6. **Re-Sync & Final Handoff (`v0.3.0`):** `assistant-b` syncs to `v0.2.0`, reads the delta, submits a fresh proposal (`prop-rel-003`), receives human approval (`v0.3.0`), and records a verified usage receipt.
7. **Runtime-Verified Output & Audit Chain Check:** The script inspects the verified releases on disk to list `versions_published`, scans the temporary directory on disk to confirm `private_key_files_found_on_disk === 0`, and calls `ProvenanceLog.verifyChain()` across all recorded events.

## Run

```bash
npm run demo
```

For machine-readable JSON output:

```bash
npm run demo -- --json
```
