# Contributing to `context-bridge-core`

Thank you for your interest in contributing to `context-bridge-core`.

## Prerequisites

- Node.js `>= 22.0.0`
- npm `>= 10`

## Local Setup

```bash
npm install
npm run typecheck
npm test
npm run demo
```

## Contribution Rules

1. **Synthetic Data Only:** All tests, fixtures, examples, and documentation must use strictly synthetic identifiers and RFC 5737 / `example.com` placeholders. Never commit personal data, local filesystem paths, or real credentials.
2. **Fail-Closed Protocol Invariants:** Changes to verification, hashing, signatures, or filesystem safety must preserve fail-closed behavior and include regression tests.
3. **Clean Scope Boundary:** Keep `context-bridge-core` vendor-neutral and free of proprietary cloud-provider adapters or UI dependencies. Cloud transport implementations belong in external adapter packages implementing the `Transport` interface.
4. **Verification Before PR:** Ensure `npm run typecheck`, `npm test`, and `npm run demo` pass cleanly on a fresh checkout.

## License

Contributions are submitted under the Apache License, Version 2.0 ([LICENSE](./LICENSE); see [NOTICE](./NOTICE)).
