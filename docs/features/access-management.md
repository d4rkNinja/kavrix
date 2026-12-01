# Access and grant management

**Feature IDs:** `KAV-GRANT-001` through `KAV-GRANT-006`  
**Specification status:** target specification with evidence-bound implementation status

## Purpose and user problem

Users need temporary, revocable, consumable authorization narrower than standing policy. Grants let people, scripts, or agents perform exact operations without distributing credentials.

## Existing implementation status

Legacy ships grant create/list/show/revoke, expiry, maximum uses, remaining-use tracking, exact command/operation/executable restrictions, field/credential scope, atomic consumption, concurrency protection, and audit outcomes. Rust is scaffolded only.

## Proposed improvements

- Guided grant creation with human-readable scope summaries.
- Clear distinction between credential/field access and exact operation grants.
- Approval workflow extensions are enhancement unless already expressed through confirmation/policy behavior.

## User journeys

Create a one-use command grant; inspect remaining uses; revoke before expiry; verify concurrent uses cannot exceed maximum; verify restore does not resurrect archived grants.

## Business rules

- Expired, revoked, exhausted, malformed, ambiguous, or unavailable grants never authorize.
- Consumption is atomic within the authoritative transaction/broker session.
- Grants are narrower than or constrained by policy where both apply.
- Grants bind stable target identities.
- Archived grants do not cross backup/restore as live authority.

## Domain entities

`Grant`, `GrantId`, `GrantScope`, `UseLimit`, `RemainingUses`, `Expiration`, `OperationRestriction`, `ExecutableRestriction`, `EnvironmentMapping`, `GrantConsumption`, `GrantRevocation`.

## Request and response contracts

Create/list/show/revoke/consume/inspect. Requests include target identity, exact operation constraints, expiry, uses, environment mapping, session/broker context. Responses are redacted metadata and never include granted plaintext.

## Validation rules and permissions

Validate expiry clock bounds, positive use counts, exact argv/operation shape, executable hash/identity, target existence, duplicate/concurrent revocation, storage revision, and broker session binding. Consumption must roll back if execution authorization fails before spawn according to documented semantics.

## CLI, TUI, and desktop interactions

- **CLI** — CLI: preserves grant create/list/show/revoke compatibility routes and exact machine-readable constraints.
- **TUI** — TUI: exposes grant creation/inspect/revoke with human-readable scope summaries, expiry, remaining uses, and revocation consequences.
- **Desktop** — Desktop: exposes guided grant workflows through typed IPC and clearly distinguishes credential/field access from exact-operation grants.
## Service dependencies

Policy evaluator, credential identity resolution, storage transactions/locking, audit, time source, broker session state, backup/firewall recovery.

## Edge cases and failure scenarios

Two concurrent consumers race final use, clock skew/expiry boundary, revoke while operation queued, target renamed/deleted, backup restore, malformed grant state, broker restart mid-session, field-level target, output-limit termination after consumption.

## Compatibility considerations

Preserve pinned legacy behavior unless an explicit approved deviation/migration exists. Record command and data deviations in the migration matrices.

## Acceptance criteria

- One shared Rust service owns business behavior.
- Required positive/negative/security/concurrency/interface evidence exists before verification.
- Interface adapters share validation, authorization, transactions, cryptography, and audit outcomes.
- Feature status, contracts, matrices, and validation evidence are updated with implementation.

## Test scenarios

Use synthetic secrets and isolated/disposable infrastructure. Include malformed input, tampering, authorization denial, expiration/revocation/conflict, cancellation, bounds, redaction/plaintext-canary, migration/compatibility, and real-platform integration tests appropriate to the feature.
