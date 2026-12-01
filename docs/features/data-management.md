# Data management

**Feature IDs:** `KAV-DATA-001` through `KAV-DATA-009`  
**Specification status:** target specification with evidence-bound implementation status

## Purpose and user problem

Users need safe import, export, backup, restore, migration, conflict handling, and transfer of credentials/history/metadata without leaking plaintext or silently activating authorization state.

## Existing implementation status

Legacy ships `.env` import, encrypted flat/structured import/export, notes/metadata/history transfer with documented attachment and isolated-history limits, optional inert policy export/import activation, database backup/verify/restore, firewall-state backup/restore discarding archived grants, overwrite/conflict controls, db migration, and best-effort source cleanup. Rust is scaffolded only.

## Proposed improvements

- Guided import/export/backup restore with dry-run previews.
- Explicit migration mappings for context/service/item simplification.
- Clear one-way-door and unsupported-artifact warnings.

## User journeys

Import `.env`; export selected/vault/structured data; import encrypted archive; backup/verify/restore database; backup/restore firewall state; dry-run migration; report conflicts; overwrite explicitly; preserve snapshots where format supports.

## Business rules

- Imported policies are inert until explicit activation.
- Grants/audit do not automatically cross transfer.
- Firewall restore discards archived grants.
- Conflict/overwrite requires explicit confirmation.
- Import/migration operations are atomic where backend supports it.
- Best-effort source cleanup is not secure erasure on SSD/copy-on-write media.

## Domain entities

`ImportBundle`, `ExportArchive`, `BackupArchive`, `FirewallStateBackup`, `MigrationPlan`, `MigrationReport`, `Conflict`, `OverwriteDecision`, `TransferManifest`, `PolicyCandidate`.

## Request and response contracts

Import/export/backup/verify/restore/migrate/dry-run. Requests include source/destination, passphrases through protected input, selection, overwrite policy, expected revisions. Responses include counts, conflicts, redacted manifest, verification result, and errors.

## Validation rules and permissions

Validate archive versions, authentication tags, manifests, bindings, size/count/nesting limits, duplicate identities, path control bytes, destination permissions, transactions, rollback anchors, unsupported attachments/history, and policy activation authority.

## CLI, TUI, and desktop interactions

- **CLI** — CLI: owns automation, compatibility routes, exact overwrite/confirmation behavior, machine-readable dry-run/conflict output, and protected file input.
- **TUI** — TUI: provides import/export/backup/migration wizards, dry-run reports, conflict resolution, progress/cancellation, and post-restore warnings.
- **Desktop** — Desktop: provides the same guided workflows through typed IPC with protected file pickers and explicit overwrite/destructive confirmation.
## Service dependencies

Credential/vault/policy/grant services, storage transactions, crypto envelopes, key/recovery verification, audit, protected filesystem, canonical serialization, migration mapping.

## Edge cases and failure scenarios

Malformed archive, wrong passphrase/binding, partial import, conflicting names/IDs, duplicate-but-not-identical credentials, old isolated history ciphertext, attachments non-rebindable, obsolete grants in sidecar, interrupted restore, source deletion failure, canonical JSON mismatch, cross-version payload v2.

## Compatibility considerations

Preserve pinned legacy behavior unless an explicit approved deviation/migration exists. Record command and data deviations in the migration matrices.

## Acceptance criteria

- One shared Rust service owns business behavior.
- Required positive/negative/security/concurrency/interface evidence exists before verification.
- Interface adapters share validation, authorization, transactions, cryptography, and audit outcomes.
- Feature status, contracts, matrices, and validation evidence are updated with implementation.

## Test scenarios

Use synthetic secrets and isolated/disposable infrastructure. Include malformed input, tampering, authorization denial, expiration/revocation/conflict, cancellation, bounds, redaction/plaintext-canary, migration/compatibility, and real-platform integration tests appropriate to the feature.
