# Storage management

**Feature IDs:** `KAV-STOR-001` through `KAV-STOR-010`

## Purpose and user problem

Users need default encrypted local storage that “just works,” while advanced users can choose named profiles and zero-knowledge MongoDB without weakening transaction, identity, rollback, or transport security.

## Existing implementation status

Legacy ships protected local files, direct MongoDB storage, up to 64 profiles, schema-v1-read/v2-write profile registry, atomic publication, ACL repair, transaction requirements, TLS policy, private catalogs, and revision anchors. Rust now has concrete local-file and zero-knowledge MongoDB adapters behind `DatabaseStorePort`, onboarding initialization with revision anchors, authenticated catalog/vault lifecycle operations, a typed profile-registry service, and CLI/desktop adapters for the implemented subset. The current implementation is **in progress**, not complete feature closure: repair/migration/key/recovery administration commands remain scaffolded, MongoDB live replica-set evidence for the new profile workflows is not yet recorded, Ratatui storage/profile workflows are not implemented, and legacy `datastore-profiles.json` byte compatibility is still unimplemented.

## Proposed improvements

Storage profiles live under advanced settings. Beginners use default local encrypted storage. Diagnostics and repair are guided but never silently weaken transport or permissions.

## User journeys

Initialize default storage; run connectivity checks; create named local/MongoDB profile; set default; inspect identity; repair permissions; migrate format; detect fork/rollback; back up before destructive repair.

## Business rules

- Storage profiles contain references/metadata, never secrets.
- MongoDB is zero-knowledge and cannot decrypt records.
- Multi-document mutations require transactions on a transaction-capable deployment.
- Remote plaintext MongoDB transport is rejected; localhost plaintext is a documented local exception; `--allow-insecure-transport` only relaxes non-local plaintext transport.
- Atomic writes, exact expected revisions, and rollback/fork anchors are mandatory.
- Legacy identity binding must be preserved.

## Domain entities

`StorageProfile`, `ProfileId`, `DatastoreIdentity`, `LocalFileBackend`, `MongoBackend`, `PrivateCatalog`, `RevisionAnchor`, `ExpectedRevision`, `StorageTransaction`, `StorageHealth`, `RepairPlan`.

## Request and response contracts

Operations accept typed profile/backend/identity/revision/repair inputs and return redacted status, health, conflict, and migration reports. Secrets or credential-bearing URIs are never response data.

## Validation rules and permissions

Validate paths, permissions, URI shape, TLS mode, transaction capability, schema versions, registry bounds, identity bindings, and destructive repair authority.

Operations: initialize, list/show/create/update/remove/select-default, check connectivity/identity, validate configuration, repair, migrate. Validate paths, permissions, Mongo URI shape/credentials, TLS mode, replica-set transaction capability, schema versions, registry size/count, atomically published files, ownership, and cross-platform protected paths.

## CLI, TUI, and desktop interactions

- **CLI** — CLI: keep advanced datastore/profile/db compatibility routes, diagnostics, repair dry-run/apply, and scriptable JSON output.
- **TUI** — TUI: present a simple default-storage path plus an advanced storage settings/diagnostics area with redacted connection metadata.
- **Desktop** — Desktop: present beginner local-storage setup by default and advanced profile management behind explicit settings; no interface implements storage logic independently.
## Service dependencies

Protected filesystem/ACL, MongoDB driver, transaction runner, crypto envelopes, key registry, revision anchor files, configuration validation, diagnostics/audit.

## Edge cases and failure scenarios

Standalone MongoDB lacking transactions, TLS mismatch, credential-bearing URIs, non-owner file permissions, symlink/hardlink attacks, partial atomic publication, concurrent profile registry writes, externally edited database, rollback/fork, quota/index failures, clock/source confusion, and cross-platform path differences.

## Compatibility considerations

Preserve byte/read compatibility for pinned legacy artifacts unless this specification or an ADR explicitly declares a migration. Record intentional deviations in `docs/migration/feature-parity.md` and, for commands, `docs/migration/command-compatibility.md`.

## Acceptance criteria

- Shared service implementation is the single business owner for the feature.
- Positive, negative, tamper, conflict, cancellation, and redaction behavior are tested at the appropriate boundary.
- CLI/TUI/desktop adapters, when present, invoke the same typed application operation and cannot bypass validation or authorization.
- Documentation, feature status, traceability, migration notes, and validation evidence are updated in the same change.

## Test scenarios

Tests use synthetic credentials, temporary storage, disposable infrastructure, and isolated homes. Required scenarios are selected from domain, service, crypto vector, storage integration, authorization regression, concurrency, migration, backup/recovery, CLI contract, Tauri IPC, React contract, TUI interaction, native platform, and performance categories according to the feature.
