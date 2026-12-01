# Activity and audit management

**Feature IDs:** `KAV-ACT-001` through `KAV-ACT-006`  
**Specification status:** target specification with evidence-bound implementation status

## Purpose and user problem

Users need a unified Activity view of security-relevant events without plaintext secrets, false immutability claims, or interface-specific audit behavior.

## Existing implementation status

Legacy ships encrypted/structured audit for runtime authorization decisions, sanitized metadata, bounded local event storage, and CLI/TUI viewing subsets. Coverage of session/recovery/config events is partial. Rust is scaffolded only.

## Proposed improvements

- Unified product term Activity while preserving advanced audit compatibility.
- Extend event coverage for sessions, recovery, configuration changes, and interface actions as enhancements.
- Structured filtering/export and policy/agent-specific views.

## User journeys

List/filter/search events; inspect details; export structured JSON; view policy/agent/execution activity; verify no plaintext secrets; understand retention limits.

## Business rules

- Never record plaintext credentials, passphrases, broker tokens, unredacted sensitive arguments, or secret-bearing output.
- Local audit is bounded evidence, not immutable independent tamper-proof storage unless separately proven.
- Event write failure behavior is fail-closed where required by authorization semantics.
- Backup/recovery support is format-specific and must not resurrect authority.

## Domain entities

`ActivityEvent`, `EventId`, `EventKind`, `Actor`, `DecisionOutcome`, `CredentialRef`, `PolicyRef`, `GrantRef`, `AgentRef`, `ExecutionRef`, `RedactedMetadata`, `RetentionWindow`.

## Request and response contracts

List/search/filter/details/export/policy-view/agent-view. Requests include vault/profile/time/kind/actor filters and bounded pagination. Responses are redacted structured events with stable schema.

## Validation rules and permissions

Validate time ranges, cursor/pagination, filter bounds, event schema versions, control sanitization, export destination protection, and bounded retention. Authorization to inspect activity is explicit.

## CLI, TUI, and desktop interactions

- **CLI** — CLI: preserves audit/activity compatibility routes and emits bounded structured JSON where supported.
- **TUI** — TUI: provides searchable timeline, detail view, policy/agent filters, redacted metadata, and safe terminal rendering.
- **Desktop** — Desktop: provides the same query/detail/filter/export workflows through typed IPC; exported files use protected destinations.
## Service dependencies

Audit writer/reader, storage/authorization-state sidecar, redaction, canonical serialization, backup/transfer, policy/agent/execution services.

## Edge cases and failure scenarios

Secret accidentally appears in argv/error/path, control sequences in labels, ring retention overwrite, corrupted sidecar, rollback restores stale events, export leaks sensitive metadata, clock skew, event loss during crash, local attacker tampering outside immutability claim.

## Compatibility considerations

Preserve pinned legacy behavior unless an explicit approved deviation/migration exists. Record command and data deviations in the migration matrices.

## Acceptance criteria

- One shared Rust service owns business behavior.
- Required positive/negative/security/concurrency/interface evidence exists before verification.
- Interface adapters share validation, authorization, transactions, cryptography, and audit outcomes.
- Feature status, contracts, matrices, and validation evidence are updated with implementation.

## Test scenarios

Use synthetic secrets and isolated/disposable infrastructure. Include malformed input, tampering, authorization denial, expiration/revocation/conflict, cancellation, bounds, redaction/plaintext-canary, migration/compatibility, and real-platform integration tests appropriate to the feature.
