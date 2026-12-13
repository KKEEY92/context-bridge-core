# Security Policy

## Scope

`context-bridge-core` is designed around **fail-closed local verification** and **human-in-the-loop authority**:

- Signed releases use detached Ed25519 signatures over canonical JSON payloads and must match an explicit human grant (`release_payload_sha256`).
- Context updates are bound to SHA-256 predecessor hashes and `base_manifest_sha256` conflict guards.
- Filesystem reads and writes enforce absolute normalized paths, symlink/hardlink rejection (`O_NOFOLLOW` + `nlink === 1`), and immutable content-addressed storage.
- The MCP stdio server exposes read-only tools (`context_bridge_check`, `context_bridge_read`, `context_bridge_delta`) and treats all retrieved context payloads as untrusted data, never executable instructions.

## Reporting a Vulnerability

If you discover a security vulnerability in `context-bridge-core`:

1. **Do not** open a public issue with exploit details or real credentials.
2. Prepare a minimal reproduction using synthetic data only.
3. Report the finding privately to the maintainer (`KKEEY`) via the repository's private security advisory channel once hosted, or via an encrypted/private contact method listed in the repository metadata.

## Non-Goals & Operational Guidance

- Never commit real signing keys, `.env` files, or private user data into a bridge transport or test fixture.
- Private keys used for release signing should remain isolated on the human maintainer's trusted host and must never be placed in `policy.json` (`keyFingerprint` explicitly rejects private key PEM blocks).
