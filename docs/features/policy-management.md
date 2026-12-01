# Policy management

**Feature IDs:** `KAV-POLICY-001` through `KAV-POLICY-010`  
**Specification status:** target specification with evidence-bound implementation status

## Purpose and user problem

Users need simple safe presets and advanced exact authorization rules that decide whether a credential or field may be revealed or injected. Policies must be reusable, explainable, testable, and consistently enforced across execution, agents, CLI, TUI, and desktop.

## Existing implementation status

Legacy 0.3.4 ships stored policy create/list/show/remove, check/explain/simulate/lint/diff/suggest, exact executable/hash/argv/cwd/TTL/uses/confirmation/reveal/deny/environment rules, inert imported candidates, activation, and required-policy mode. It lacks guided beginner presets and a distinct public edit workflow. Rust is scaffolded only.

## Proposed improvements

- Beginner presets: allow selected executable, require confirmation, allow one operation, restrict project directory, limited duration, deny plaintext reveal, deny all use.
- Advanced typed editor uses the same evaluator.
- Treat edit as enhancement when it is more than replacement-through-create.
- Prefer stable credential/field identities while preserving legacy canonical references.

## User journeys

Create a preset; inspect/list; simulate and explain a decision; lint/diff/suggest; export inert candidates; review and activate; bind exact argv; enforce required mode in a new vault.

## Business rules

- Explicit deny wins over every allow/grant.
- Required-policy injection mode cannot be bypassed by `--no-config`.
- Policies bind stable identities wherever possible; rename/move must not broaden access.
- Expired/exhausted/malformed/ambiguous policy state denies.
- Imported policies are inert until explicit activation.
- Existing vault enforcement is never silently changed by migration.

## Domain entities

`Policy`, `PolicyId`, `PolicyRule`, `ExecutableRule`, `ArgvRule`, `WorkingDirectoryRule`, `DurationRule`, `UseLimit`, `ConfirmationRequirement`, `RevealRule`, `DenyRule`, `EnvironmentMapping`, `PolicyDecision`, `PolicyCandidate`, `PolicyActivation`.

## Request and response contracts

Operations: create, inspect, edit/enhancement, list, remove, simulate, explain, lint, compare, suggest, export, import candidates, review, activate. Requests include vault/profile context, target credential/field identity, rule set, dry-run input, expected revision. Responses include typed allow/deny, reasons, redacted constraints, candidate diff; never plaintext secrets.

## Validation rules and permissions

Validate executable identity/hash encoding, exact argv structure, cwd normalization, TTL/use bounds, environment variable names, duplicate/conflicting rules, canonical references, schema versions, activation authority, and dangerous overbroad combinations. Deny precedence and policy errors fail closed.

## CLI, TUI, and desktop interactions

- **CLI** — CLI: preserves advanced policy compatibility routes, machine-readable check/explain output, candidate review/activation, and lint/diff/suggest workflows.
- **TUI** — TUI: provides preset wizard, advanced editor, decision explainer, candidate diff review, activation confirmation, and deny-precedence warnings.
- **Desktop** — Desktop: provides the same preset/advanced policy workflows through typed IPC with accessible rule visualization; no evaluation occurs in React.
## Service dependencies

Credential/vault identity resolution, authorization evaluator, storage transactions, executable identity verification, audit, canonical serialization, migration mapping, confirmation workflow.

## Edge cases and failure scenarios

Explicit deny plus allow conflict, wildcard/empty argv, script executables, symlink/renamed executables, hash mismatch, cwd symlink race, expired policy, required mode, deleted credential, field rename, imported candidate tampering, concurrent activation, legacy reference ambiguity.

## Compatibility considerations

Preserve pinned legacy behavior unless an explicit approved deviation/migration exists. Record command and data deviations in the migration matrices.

## Acceptance criteria

- One shared Rust service owns business behavior.
- Required positive/negative/security/concurrency/interface evidence exists before verification.
- Interface adapters share validation, authorization, transactions, cryptography, and audit outcomes.
- Feature status, contracts, matrices, and validation evidence are updated with implementation.

## Test scenarios

Use synthetic secrets and isolated/disposable infrastructure. Include malformed input, tampering, authorization denial, expiration/revocation/conflict, cancellation, bounds, redaction/plaintext-canary, migration/compatibility, and real-platform integration tests appropriate to the feature.
