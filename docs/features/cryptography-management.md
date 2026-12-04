# Security management

**Feature IDs:** Feature 10 security-management operations

## Purpose and user problem

Users need accurate inspection of encryption and integrity protection without choosing algorithms or interpreting raw keys. Security UI must distinguish static configuration, structural inspection, and actual authenticated verification.

## Existing implementation status

Rust now has `SecurityService` for fixed-suite information, read-only structural status/inspection, and authenticated integrity verification delegated to `KeyService`. The CLI exposes `security status|inspect|verify|crypto|integrity`. TUI and desktop integration evidence is recorded in validation evidence/handoff only after their adapters compile and pass gates; no unsupported completion claim is made here.

## Proposed improvements

Keep advanced details collapsed and explanatory. Never expose arbitrary insecure cipher/KDF configuration, raw keys, or misleading security scores. Expand inspection only through shared service contracts.

## User journeys

Inspect fixed suite; inspect key-file/database protection structure; authenticate and verify catalog/vault/anchor integrity; receive actionable warnings for missing or unsafe files.

## Business rules

- Security inspection is read-only unless an explicitly authenticated key operation is selected.
- File existence is never verification.
- Verification requires owner authentication and exact revision-anchor equality.
- No raw key material or decrypted plaintext appears in output.
- Fail closed for malformed/tampered/unsafe state.

## Domain entities

`CryptoInformation`, `SecurityStatus`, `SecurityInspection`, `SecurityVerification`, `IntegrityState`, `ProtectionStatus`, and sanitized `SecurityWarning`.

## Request and response contracts

Requests accept profile/config/key-file routing and protected authentication input where verification is requested. Responses contain fixed suite metadata, structural protection facts, explicit verification booleans, revisions, and public identifiers only.

## Validation rules and permissions

Profile and key-file paths are protected-path validated. MongoDB requires invocation-scoped URI. Authenticated verification must validate owner slot, catalog, all vaults, and revision anchors. Output is terminal-safe and JSON-stable.

## CLI, TUI, and desktop interactions

- **CLI** — CLI: `security status|inspect|verify|crypto|integrity` are thin adapters over shared services with protected stdin/masked input and stable errors.
- **TUI** — TUI: security overview, fixed crypto details, integrity verification, and key workflows use the same services; evidence is recorded only after verification.
- **Desktop** — Desktop: settings security screens use typed Tauri IPC and never webview cryptography; evidence is recorded only after verification.
## Service dependencies

Depends on `KeyService`, `CryptoPrimitives`, protected filesystem, profile registry, database store factory, and revision-anchor helpers.

## Edge cases and failure scenarios

Missing profiles/key files/anchors, broad permissions, malformed armor, wrong passphrase, cross-database binding, catalog or vault tampering, rollback/fork evidence, unavailable storage, Mongo URI absence, and ambiguous mutation commits.

## Compatibility considerations

Security inspection must accurately reflect existing legacy-compatible formats. Verification cannot bypass rollback protection for convenience. Recovery healing semantics belong to the recovery feature and must not silently alter trusted anchors.

## Acceptance criteria

- Shared service implementation is the single business owner for the feature.
- Positive, negative, tamper, conflict, cancellation, and redaction behavior are tested at the appropriate boundary.
- CLI/TUI/desktop adapters invoke the same typed operation and cannot bypass validation.
- Documentation, status, traceability, migration notes, and validation evidence are updated in the same change.

## Test scenarios

Use synthetic databases/key files and adversarial mutations. Cover primitive vectors, malformed inputs, wrong passphrases/bindings, anchor rollback/fork, secret redaction, protected filesystem failures, CLI contracts, TUI interaction, raw IPC probes, parity, and cross-platform filesystem behavior.
