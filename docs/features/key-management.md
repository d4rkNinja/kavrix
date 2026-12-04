# Key management

**Feature IDs:** `KAV-KEY-001` through `KAV-KEY-007`

## Purpose and user problem

Users need owner access to encrypted vaults through protected keys without understanding wrapping internals. Advanced users can copy, verify, rewrap, and rotate/replace access material with explicit security semantics.

## Existing implementation status

Legacy ships portable keys (`cvk1_`), recovery keys (`cvr1_`), owner/share key slots, strict ASCII key files, protected destinations, key verification/status/copy/rewrap/passphrase workflows, one-time share-key bootstrap, and binding checks. Rust now implements centralized owner-key status, authenticated verification, passphrase rewrapping, protected copies, version-2 whole-database share creation, and first-use bootstrap consumption through shared services. Recovery-authenticated owner-key replacement is implemented through `KeyService::reset_passphrase_with_recovery` and exposed by public CLI `auth recover`, hidden `recovery use`, the TUI pre-launch recovery path, and desktop `key_recovery_reset`. It rotates the owner key/slot only, not database/vault roots or encrypted payloads. Portable `cvk1_`/`cvr1_` copy-string workflows remain deferred.

## Proposed improvements

Clearly distinguish passphrase change (rewrap), owner-key replacement, cryptographic rotation, and whole-database sharing. Do not represent share keys as fine-grained multi-user sharing.

## User journeys

Create/verify portable key; copy to protected destination; change passphrase; inspect key status; create one-time share bootstrap; replace owner access using recovery; revoke obsolete access where supported.

## Business rules

- Key files are protected filesystem artifacts with exact parsing and binding validation.
- Passphrase change rewraps existing material; it is not proof of cryptographic key rotation.
- Whole-database sharing grants broad access and is not fine-grained or revocable per credential.
- Binding mismatches fail closed.
- Protected key material never enters argv, logs, audit, or ordinary output.

## Domain entities

`OwnerKeySlot`, `ShareKey`, `PortableKeyFile`, `KeyFileBinding`, `KeyStatus`, `KeyCopyRequest`, `RewrapRequest`, `PassphraseChangeRequest`, `OwnerReplacementRequest`, and exact armored file grammar. Legacy unprotected files are exactly 7 lines; protected files exactly 17 lines with fixed-order headers, strict ASCII/LF, maximum 16,384 bytes.

## Request and response contracts

Operations accept typed key-file paths, bindings, protection input references, slot identities, expected revisions, and destination/conflict policy. Responses return redacted status/binding/verification metadata, never portable/recovery key material.

## Validation rules and permissions

Validate armor grammar, file size, exact line ordering, KDF parameters, binding, destination protection, passphrases through approved channels, profile/vault identity, and conflicting slots. Only owner-authorized operations may rewrite/replace access material.

## CLI, TUI, and desktop interactions

- **CLI** — CLI: preserves advanced key verification/status/copy/rewrap/passphrase/share/recovery replacement compatibility routes.
- **TUI** — TUI: provides guided key status, verification, copy destination selection, and passphrase-change explanation without displaying key material.
- **Desktop** — Desktop: provides guided key lifecycle workflows through typed IPC, protected file pickers, and clear warnings that share keys are whole-database access.
## Service dependencies

CLI compatibility routes remain advanced. TUI/desktop provide guided key status/copy/passphrase workflows. Dependencies are crypto, protected filesystem, profile/storage identity, recovery, session unlock, audit.

## Edge cases and failure scenarios

Wrong binding, corrupt armor, wrong passphrase, unprotected key file, excessive file size, non-owner permissions, destination conflicts, partial copy, stale key after rotation, copied ciphertext snapshots, sharing-key misuse, recovery replacement race, platform filesystem differences.

## Compatibility considerations

Preserve byte/read compatibility for pinned legacy artifacts unless this specification or an ADR explicitly declares a migration. Record intentional deviations in `docs/migration/feature-parity.md` and, for commands, `docs/migration/command-compatibility.md`.

## Acceptance criteria

- Shared service implementation is the single business owner for the feature.
- Positive, negative, tamper, conflict, cancellation, and redaction behavior are tested at the appropriate boundary.
- CLI/TUI/desktop adapters, when present, invoke the same typed application operation and cannot bypass validation or authorization.
- Documentation, feature status, traceability, migration notes, and validation evidence are updated in the same change.

## Test scenarios

Tests use synthetic credentials, temporary storage, disposable infrastructure, and isolated homes. Required scenarios are selected from domain, service, crypto vector, storage integration, authorization regression, concurrency, migration, backup/recovery, CLI contract, Tauri IPC, React contract, TUI interaction, native platform, and performance categories according to the feature.
