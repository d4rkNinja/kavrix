# Recovery management

**Feature IDs:** `KAV-REC-001` through `KAV-REC-006`

## Purpose and user problem

Users need independent recovery material for owner access without creating silent ownership takeover, rollback acceptance, or resurrection of obsolete authorization.

## Existing implementation status

Legacy ships recovery kits, slots, verification/status/revocation, final-slot protection, independent recovery passphrases, binding validation, owner recovery, and firewall recovery behavior that discards archived grants. Rust implements the owner-access recovery reset subset through `KeyService::reset_passphrase_with_recovery`: recovery kit + independent recovery passphrase authenticate an active recovery slot, then replace the owner key/slot and owner key file in place without rotating database/vault roots or encrypted payloads. Standalone recovery-kit create/verify/status/revoke and firewall recovery remain scaffolded/deferred.

## Proposed improvements

Guided creation and storage instructions, mandatory verification in beginner onboarding, explicit separation from ordinary backups, and clearer explanation that recovery cannot erase copied ciphertext snapshots.

## User journeys

Create and verify a recovery kit during onboarding; inspect status; revoke obsolete slots; use a kit to replace owner access after loss; restore firewall state without resurrecting archived grants.

## Business rules

- Recovery kits are independently protected and bound to database/vault identity.
- Recovery use is explicit, audited, and never silent.
- Revocation and final-slot behavior follow legacy safety rules.
- Restoring firewall state discards archived grants and must not resurrect temporary authority.
- Recovery is not a backup of every historical ciphertext copy and cannot revoke already copied data.

## Domain entities

`RecoveryKit`, `RecoveryKitId`, `RecoverySlot`, `RecoveryBinding`, `RecoveryStatus`, `RecoveryVerification`, `OwnerRecoveryRequest`, `RecoveryRevocation`, `FirewallRestoreResult`.

## Request and response contracts

Operations accept typed kit/slot/database identities, protected input references, destination policy, expected revisions, and explicit confirmation metadata. Responses expose verification/status/count/binding results without recovery keys or passphrases.

## Validation rules and permissions

Validate exact file format, binding, passphrase behavior, slot state, database identity, atomic slot mutation, expected revisions, protected destination, and conflicting recovery operations. Only authorized owner/recovery material may trigger owner replacement; malformed or partial state fails closed.

## CLI, TUI, and desktop interactions

- **CLI** — CLI: preserves recovery kit create/verify/status/revoke/use compatibility operations and protected stdin-file contracts.
- **TUI** — TUI: guides kit creation, verification, storage instructions, revocation warnings, and owner-recovery confirmation.
- **Desktop** — Desktop: provides the same guided recovery workflows with explicit risk explanations and protected destination selection.
## Service dependencies

Crypto, key management, protected filesystem, storage transactions, authorization-state backup/restore, audit, and migration/compatibility fixtures.

## Edge cases and failure scenarios

Wrong recovery passphrase, kit for another database, corrupted kit, revoked/final slot, partially consumed recovery, lost independent passphrase, copy of old ciphertext, restore racing active sessions, archived grant resurrection, backup missing authorization sidecar, unsupported legacy generation.

## Compatibility considerations

Preserve byte/read compatibility for pinned legacy artifacts unless this specification or an ADR explicitly declares a migration. Record intentional deviations in `docs/migration/feature-parity.md` and, for commands, `docs/migration/command-compatibility.md`.

## Acceptance criteria

- Shared service implementation is the single business owner for the feature.
- Positive, negative, tamper, conflict, cancellation, and redaction behavior are tested at the appropriate boundary.
- CLI/TUI/desktop adapters, when present, invoke the same typed application operation and cannot bypass validation or authorization.
- Documentation, feature status, traceability, migration notes, and validation evidence are updated in the same change.

## Test scenarios

Tests use synthetic credentials, temporary storage, disposable infrastructure, and isolated homes. Required scenarios are selected from domain, service, crypto vector, storage integration, authorization regression, concurrency, migration, backup/recovery, CLI contract, Tauri IPC, React contract, TUI interaction, native platform, and performance categories according to the feature.
