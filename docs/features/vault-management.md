# Vault management

**Feature IDs:** `KAV-VAULT-001` through `KAV-VAULT-008`

## Purpose and user problem

Users need isolated encrypted collections for environments or trust domains without managing key hierarchy internals. Vault operations must be safe, explicit, and independent of storage backend implementation details.

## Existing implementation status

Legacy ships multi-vault database containers with independent vault root keys, listing, creation, rename, metadata, and destructive operations. Legacy v2 flat stores are single-vault compatibility artifacts. Rust implements vault listing/status/create/rename/selection/removal subsets and a hidden CLI `destroy` workflow for authenticated file-backed entire-database destruction. Rust database destruction currently removes the database container, owner key, validated same-database key/recovery artifacts and adjacent anchors, lock artifacts, and the selected profile registration; MongoDB destruction, TUI destruction, desktop destruction, and legacy v2 single-vault destroy parity remain unimplemented.

## Proposed improvements

- “Vault” is the only beginner-facing term.
- Safe metadata summaries hide ciphertext internals.
- Lock/unlock lifetimes are explicit; closing UI is not locking.
- Guided onboarding creates a default vault automatically when appropriate.

## User journeys

Create/select/rename/list vaults; inspect integrity/counts; lock/unlock; remove only after exact confirmation and backup warnings; migrate legacy flat stores into vaults.

## Business rules

- Each vault has an independent root key and stable vault identity.
- Vault selection/default is non-secret configuration, not authority.
- Destructive operations require exact confirmation and must fail closed on ambiguity or corruption.
- Vault deletion/removal semantics must distinguish single-vault removal, entire-database destruction, profile removal, and key/recovery artifact deletion.
- Modern entire-database destruction is authenticated, previewed before confirmation, serialized against cooperating database mutations, and limited to storage/key/recovery artifacts proven or explicitly validated as bound to the same database. Custom recovery copies outside the discoverable owner-key directory must be explicitly supplied; unknown or foreign artifacts must not be deleted.
- Renaming a vault does not change vault identity or authorization bindings.

## Domain entities

`Vault`, `VaultId`, `VaultMetadata`, `VaultSummary`, `VaultSelection`, `VaultLockState`, `VaultIntegrityReport`, `VaultDestructionProof` where legacy formats require it.

## Request and response contracts

Create/list/show/select-default/rename/remove/lock/unlock/inspect/count. Mutations require profile/session context, exact vault identity, expected revision where applicable, and explicit overwrite/destructive confirmation metadata. Responses expose safe metadata; no key material or decrypted credential values.

## Validation rules and permissions

Validate vault IDs/names, counts, metadata bounds, key slots, revision anchors, payload versions, active grants/policies, and destructive confirmation strings. Authorization is owner-level unless a narrower operation is explicitly defined. Locking must best-effort destroy wrapped/unwrapped key material held by the process/session.

## CLI, TUI, and desktop interactions

- **CLI** — CLI: expose compatible vault/database operations plus simplified vault workflows with exact destructive confirmation and machine-readable metadata options. Hidden `kavrix destroy` is implemented only for authenticated file-backed entire-database destruction; it requires `DESTROY <databaseId>` and `DELETE REVISION <revision>` exact confirmations, validates repeatable `--artifact` key/recovery files, and reports deleted/remaining artifacts truthfully.
- **TUI** — TUI: expose vault picker, safe metadata/counts, lock/unlock state, integrity results, and protected destructive confirmation; closing the TUI is not locking.
- **Desktop** — Desktop: expose vault picker/detail/status, guided create/rename/remove, explicit lock/unlock, and integration warnings; closing a window is not locking.
## Service dependencies

Storage profiles/transactions, database/vault cryptography, key-file handling, session state, authorization-state sidecars, audit, protected filesystem, revision anchors.

## Edge cases and failure scenarios

Corrupt vault metadata, mixed flat/database generations, profile deletion with remaining data, incomplete migration, key missing, vault opened elsewhere, rollback/fork, duplicate display names, failed lock cleanup, partial destruction after validated deletion begins, custom recovery copies unknown to the profile, close-without-lock, and restore of obsolete ciphertext.

## Compatibility considerations

Preserve byte/read compatibility for pinned legacy artifacts unless this specification or an ADR explicitly declares a migration. Record intentional deviations in `docs/migration/feature-parity.md` and, for commands, `docs/migration/command-compatibility.md`.

## Acceptance criteria

- Shared service implementation is the single business owner for the feature.
- Positive, negative, tamper, conflict, cancellation, and redaction behavior are tested at the appropriate boundary.
- CLI/TUI/desktop adapters, when present, invoke the same typed application operation and cannot bypass validation or authorization.
- Documentation, feature status, traceability, migration notes, and validation evidence are updated in the same change.

## Test scenarios

Tests use synthetic credentials, temporary storage, disposable infrastructure, and isolated homes. Required scenarios are selected from domain, service, crypto vector, storage integration, authorization regression, concurrency, migration, backup/recovery, CLI contract, Tauri IPC, React contract, TUI interaction, native platform, and performance categories according to the feature.
