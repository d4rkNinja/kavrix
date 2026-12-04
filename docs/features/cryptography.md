# Cryptography

**Feature IDs:** `KAV-CRYPTO-001` through `KAV-CRYPTO-008`

## Purpose and user problem

Cryptography must protect vaults, keys, recovery material, exports, authorization state, session material, and revision anchors without exposing implementation complexity. Compatibility with legacy ciphertext is a hard migration requirement.

## Existing implementation status

Legacy uses XChaCha20-Poly1305-IETF detached envelopes, Argon2id, HKDF-SHA-256, HMAC-SHA-256 anchors, SHA-256 executable fingerprints, versioned AAD, independent key hierarchy, and exact domain strings. Rust now has a centralized primitive boundary, production RustCrypto adapter, compatible database/vault envelopes, owner/share key-file armor, metadata digests, and revision-anchor helpers. Some advanced future domains, portable copy-string formats, full MongoDB evidence, cross-platform evidence, and independent third-party review remain open.

## Proposed improvements

Centralize all primitives and envelope encoding in one crypto infrastructure module. Transcribe exact legacy formats mechanically from source/tests and fixtures; do not rely on summaries. Document all compatibility deviations as migrations.

## Business rules

- Never invent primitives or implement fake encryption.
- Use reviewed libraries with versioned authenticated envelopes.
- Preserve legacy nonce/tag sizes, domain strings, encoding, canonical AAD, checksums, and byte ordering unless an explicit format migration is approved.
- New master/authentication key-file passphrases require at least 8 bytes; recovery-kit passphrases require at least 16 bytes. Unlock accepts arbitrary length within the documented bound and fails uniformly.
- Constant-time comparisons apply where comparison of secrets/tags is required.
- Zeroization is best effort and documented, not absolute.

## User journeys

Operators do not perform routine cryptographic workflows directly. Developers migrate/open legacy artifacts, rotate or unwrap keys through key/vault operations, verify backups/exports, and receive uniform failure when authentication or compatibility validation fails.

## Domain entities

`SecretBytes`, `PortableKey`, `RecoveryKey`, `DeviceKey`, `DatabaseRootKey`, `VaultRootKey`, `GroupKey`, `ItemKey`, `AttachmentKey`, `KeyEncryptionKey`, `PassphraseDerivation`, `HkdfDerivation`, `EncryptionEnvelope`, `AadContext`, `RevisionAnchorKey`, and exact file/envelope parsers.

## Request and response contracts

Crypto operations accept typed key/envelope/derivation/AAD inputs and return typed plaintext/key/envelope results or uniform typed authentication/format errors. They never accept interface formatting, raw command strings, or unbounded untrusted input.

## Validation rules and permissions

Reject malformed versions, wrong sizes, invalid base64url/canonical JSON, excessive KDF parameters, wrong algorithm/context, tag mismatch, corrupted armor, non-strict file bytes, context substitution, and rollback. Argon2id bounds are memory 65,536–262,144 KiB, passes 3–10, parallelism 4–16, 16-byte salts, 32-byte output for vault material. Portable key/recovery checksum uses first 5 bytes of SHA-256 over exact domain string plus key.

## CLI, TUI, and desktop interactions

- **CLI** — CLI: does not expose primitives as beginner workflow; advanced compatibility commands use crypto only through owning key/vault/backup services.
- **TUI** — TUI: never implements or displays cryptographic internals as ordinary workflow; it surfaces only safe verification/status outcomes.
- **Desktop** — Desktop: never performs cryptography in React or the webview; all operations invoke Rust services through typed IPC.
## Service dependencies

No user interface owns crypto. Feature services request operations through crypto ports. Dependencies include secure randomness, canonical serialization, protected filesystem, keychain, and fixture vectors.

## Edge cases and failure scenarios

Wrong passphrase/key, tag mismatch, domain confusion, legacy `credvault` versus `kavrix` strings, null bytes in checksum domains, armor exact line counts, truncation, canonical-JSON collation differences, allocator copies, keychain provider differences, migration failure after key unwrap, and ciphertext copied/rolled back at storage level.

## Compatibility considerations

Preserve byte/read compatibility for pinned legacy artifacts unless this specification or an ADR explicitly declares a migration. Record intentional deviations in `docs/migration/feature-parity.md` and, for commands, `docs/migration/command-compatibility.md`.

## Acceptance criteria

- Shared service implementation is the single business owner for the feature.
- Positive, negative, tamper, conflict, cancellation, and redaction behavior are tested at the appropriate boundary.
- CLI/TUI/desktop adapters, when present, invoke the same typed application operation and cannot bypass validation or authorization.
- Documentation, feature status, traceability, migration notes, and validation evidence are updated in the same change.

## Test scenarios

Tests use synthetic credentials, temporary storage, disposable infrastructure, and isolated homes. Required scenarios are selected from domain, service, crypto vector, storage integration, authorization regression, concurrency, migration, backup/recovery, CLI contract, Tauri IPC, React contract, TUI interaction, native platform, and performance categories according to the feature.
