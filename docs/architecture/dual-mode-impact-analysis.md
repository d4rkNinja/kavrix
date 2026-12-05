# Dual-mode vault impact analysis

**Status:** implementation-planning analysis for the dual-mode vault, projects,
dynamic environments, managed execution, and usage upgrade.

## Baseline inventory

The current Rust implementation is a single-package modular monolith. The
implemented shared engine is centered on `CredentialService`: it owns profile
unlock, vault-root custody, authenticated payload reads, revision-checked vault
mutations, credential/template/folder/tag/note projections, and cross-process
storage locking. File and MongoDB adapters persist the same encrypted database
and vault documents and are structurally zero-knowledge.

The vault payload is a strict serde model in `src/modules/credential/legacy.rs`.
All credential values are plaintext only inside the already decrypted vault
payload; persistence is protected by the vault-wide authenticated encryption
envelope. Payload schema versions 1-3 are accepted. Organization and secure
note collections are additive optional collections. Legacy `projectContexts`
are credential-routing compatibility data and are not product Projects.

The execution, policy, grant, approval, agent, session, audit, backup, transfer,
and utility services are still fail-closed deferred boundaries. There is no
usable existing policy/grant evaluator, authorization broker, project-file
parser, process runner implementation, or audit event store in the Rust engine.
`src/infrastructure/process/mod.rs` contains only shell-free port contracts.
This is a hard implementation constraint, not a documentation gap.

The CLI uses centralized clap parsing, a typed route catalog, and one folder per
leaf command. Credential leaf adapters unlock the invocation-scoped service via
masked prompt or protected stdin frames. `kavrix run` is registered but deferred.
The Ratatui application is a credential/organization/security manager over
`CredentialService`. Desktop uses typed Tauri IPC adapters over the same
credential service; React has working credential, note, organization, storage,
and security screens plus the approved shadcn/Arc-style component inventory.

## Impact on shared models

The vault payload is the correct encrypted persistence boundary for Projects,
Environments, execution records, and usage events because they are vault-owned
private data and because file/MongoDB parity is mandatory. New additive
collections will be optional for backward-compatible reads of existing vaults:

- `projects`: stable product project entities;
- `usageEvents`: bounded redacted event records;
- `executions`: bounded managed-execution records.

Projects are distinct from legacy `projectContexts` and credential folders.
Environments are nested stable entities keyed by project and vault. Variable
values reuse the existing legacy field-value representation used by credential
fields, so no second encryption format or independent plaintext secret store is
introduced. The vault-wide AEAD envelope remains the encryption-at-rest
boundary.

Existing vaults do not require a destructive migration: absent collections mean
an empty Projects collection and empty usage/execution history. When a project
workflow first mutates a vault the payload is validated and written with the
additive schema. This is an intentional forward data-format evolution; legacy
versions of Kavrix must not be expected to interpret the new product entities.

## Reuse decisions

- `CredentialService::read_payload` and `mutate` remain the only vault payload
  transaction boundaries. Project/environment/usage services compose it rather
  than opening storage directly.
- `CredentialService` remains the authentication and credential-authority
  owner. Credential references resolve through its existing stable item/field
  projection and reveal-policy checks.
- The existing revision anchor, mutation lock, payload canonicalization, and
  authenticated envelope path is reused unchanged.
- CLI unlock/stdin-frame helpers are reused by all new leaf adapters.
- Tauri blocking-worker IPC patterns, typed transport validation, least-
  privilege capability registration, and frontend service validation are reused.
- Ratatui rendering/input components are reused; project state remains
  presentation-only.

## Security implications and constraints

1. Owner unlock is necessary but not sufficient for sensitive credential field
   use. Reference resolution must enforce the underlying field's reveal policy;
   `never` fails closed and `confirm` requires explicit execution confirmation.
2. Reauthentication-policy `always` currently denies reveal in credential code;
   the same restriction applies to execution resolution.
3. Because stored policy/grant/agent infrastructure is absent, `--policy`,
   `--grant`, and `--agent` cannot be treated as decorative flags. They must
   fail closed until real implementations exist. Agent execution is therefore
   blocked rather than emulated.
4. Execution is process hygiene, not sandboxing. Unix direct-child/process-
   group cleanup can be implemented safely. Windows Job Object evidence and
   detached-descendant guarantees are unavailable and must not be claimed.
5. Usage events may contain identifiers, labels, revisions, timings, command
   metadata, counts, and outcomes, never variable/credential values, passphrases,
   key material, tokens, stdout, stderr, or secret-bearing argv. Conservative
   sanitization/redaction is mandatory.
6. Project configuration files are untrusted non-secret references. They never
   override vault authorization or silently select an environment.

## Concurrency and storage impact

Vault mutations remain revision-checked and cross-process locked. Usage/execution
writes are additive bounded records inside the same vault mutation. This avoids
an unencrypted sidecar and preserves file/MongoDB parity, but it means every
execution start/finish rewrites the vault document. Records are strictly bounded
and old completed execution/event records are compacted by stable retention
limits. High-frequency execution is therefore supported but not optimized; this
trade-off must remain documented.

## Interface impact

- CLI gains `project`, `env`, `usage`, and a real `run` adapter. Existing flat
  credential commands do not require project or environment flags.
- Ratatui gains a top-level Credentials/Projects mode switch. The first
  implementation will prioritize real project/environment CRUD, import,
  variable management, validation/comparison, and usage inspection over visual
  parity with desktop.
- Desktop gains a vault workspace mode switcher, Projects workspace, usage
  view, typed IPC, and command builder. Direct desktop execution must use the
  same Rust execution service; unrestricted shell execution is forbidden.
- Mode switching is presentation state only and never changes profile, vault,
  cryptographic context, or authority.

## Major risks

- Implementing the full legacy policy/grant/agent broker is outside the current
  engine's implemented foundation. Pretending otherwise would violate the
  security rules. Unsupported privileged execution flags must fail closed.
- Cross-process termination cannot be made PID-reuse-safe on macOS with the
  current platform adapters. Termination support must be narrow and honestly
  limited; unsupported paths fail closed.
- TUI integration is large because the existing app is credential-centric.
  Reuse must avoid duplicating business logic in presentation handlers.
- Whole-vault usage writes can encounter revision conflicts under concurrent
  interfaces. Conflicts are explicit retryable errors rather than silently
  dropping observability events.

## Implementation ordering contract

1. Add additive payload wire types and validation.
2. Implement project/environment domain services and tests.
3. Implement resolver, dotenv parser, comparison, validation, and credential
   reference dependency checks.
4. Implement usage/execution records inside the encrypted payload.
5. Implement shell-free managed process execution.
6. Add CLI adapters and black-box workflow tests.
7. Add Tauri IPC and React workspace.
8. Add Ratatui workflows.
9. Review, validate, document evidence and explicit non-claims.
