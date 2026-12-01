# Rule 06 — Service reuse rules

## Mandatory reuse search

Before introducing any implementation, perform and record this search:

1. Search for equivalent functions or workflows in `src/modules/`.
2. Inspect the owning feature module and its contracts.
3. Inspect `core`, `security`, `shared`, and `infrastructure` ports.
4. Inspect legacy implementation evidence when compatibility applies.
5. Decide whether an existing service can be extended without weakening cohesion.
6. Introduce a new abstraction only when the boundary is justified by substitution, platform adaptation, or ownership.

## Never duplicate

- Encryption/decryption and key derivation.
- Passphrase, credential, field, path, or policy validation.
- Credential persistence and transaction handling.
- Authorization evaluation.
- Grant consumption.
- Session expiration and cleanup.
- Audit sanitization.
- Filesystem permission validation.
- Atomic file writes.
- Executable identity verification.
- Error conversion.
- Secret redaction.
- Stdin-frame parsing.
- Canonical serialization.

## Ownership

Business-specific code remains in its owning feature module. `shared` is only for genuinely reusable business-independent utilities. Do not create `common`, `util`, `helpers`, or `misc` dumping grounds.

## Interface independence

The service owns validation, authorization orchestration, transaction boundaries, cryptography orchestration, and audit outcomes. CLI/TUI/desktop adapters may differ in interaction and formatting but not in security decisions.

## Review evidence

A service-reuse review must identify the single owning implementation for each operation. If two implementations exist, the review is not complete until one is removed or the duplication is explicitly justified as interface-only adaptation with no duplicated rules.
