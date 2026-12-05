# Dual-mode vault architecture

## Encrypted persistence boundary

Projects, environments, execution records, and usage events are vault-owned private data and are persisted inside the existing authenticated vault payload (`StructuredVaultPayload`). They are additive optional collections (`projects`, `executions`, `usageEvents`) introduced with payload schema version 4. Existing payload versions 1-3 continue to parse through serde defaults, and old vaults simply have empty project/usage collections.

The vault-wide AEAD envelope remains the only encryption-at-rest boundary. Direct environment values reuse the existing field-value representation. There is no second secrets database, sidecar log, or independent encryption format.

## Domain model

- `ProjectRecord`: opaque stable `project_*` ID, owning vault ID, display and normalized name, optional description/icon/color, optional default environment ID, nested environments, revision, timestamps. Names are not identity.
- `EnvironmentRecord`: opaque stable `env_*` ID, owning project and vault IDs, display and normalized name, optional description, variables, bounded non-secret revision history, revision, timestamps.
- `EnvironmentVariableRecord`: opaque stable `envvar_*` ID, name, source, sensitivity, optional description, required flag, revision, timestamps.
- `EnvironmentValueSourceRecord`: `direct { value }` or `credentialReference { credentialId, fieldKey }`. References bind stable identities and never copy the referenced value.

Bounds: 1,000 projects per vault, 256 environments per project, 1,000 variables per environment, 200 history entries per environment, 1 MiB per direct value.

## Service ownership

- `ProjectService` owns project lifecycle and composes `CredentialService` read/mutation ports.
- `EnvironmentService` owns environment and variable lifecycle, dotenv parsing/import, comparison, validation, and authorized resolution.
- `ExecutionService` owns managed process execution and writes execution/usage records through `UsageService`.
- `UsageService` owns event/execution queries, statistics, append, and bounded retention.
- `CredentialService` remains the authentication, vault-root, payload-transaction, and credential authority owner.

No interface adapter opens storage directly, and no business rule is duplicated in CLI, TUI, or React.

## Identity, revisions, and concurrency

All mutations go through the existing revision-checked, cross-process-locked vault mutation path. Every project/environment/variable mutation increments the owning revisions and returns a receipt with the new environment/project and vault revisions. Project and environment renames preserve IDs, so policies, references, and historical usage remain meaningful.

Whole-vault mutation means concurrent CLI/TUI/desktop writers can receive explicit revision conflicts. Conflicts are retryable errors, never silently dropped records.

## Resolution and execution path

`EnvironmentService::resolve_authorized(vault, project, orderedEnvironments, confirmed)`:

1. resolves each environment in the caller's explicit order;
2. rejects duplicate effective variable names fail-closed;
3. resolves direct values from the decrypted payload;
4. resolves credential references through the credential projection and enforces the referenced field's reveal policy (`never` fails closed; `confirm` requires explicit confirmation);
5. returns zeroizing values plus environment and credential revisions for the execution trace.

`ExecutionService::run_managed` then validates the request, resolves the executable and working directory, rejects secret-bearing arguments, constructs a minimal inherited environment, spawns the child without a shell, captures bounded output, enforces timeout, records lifecycle events, and returns the exit status.

## Usage model

`ExecutionRecord` stores invocation metadata and lifecycle state (IDs, project/environment names and revisions, credential reference revisions, requester/source/agent attribution, sanitized executable/arguments, working directory, process IDs, timestamps, duration, status, exit code, failure classification, termination/cleanup outcomes, variable counts). `UsageEventRecord` stores one sequenced, redacted timeline event.

Retention is bounded: 2,000 usage events, 500 execution records, 128 trace events per execution. No environment values, credentials, keys, tokens, passphrases, stdout/stderr, or secret-bearing arguments are persisted.

## Interface adapters

CLI routes live under `src/commands/{project,env,run,usage}/`; TUI screens under `src/presentation/tui/`; desktop IPC under `src/infrastructure/ipc/project.rs` with typed `deny_unknown_fields` transports and per-command Tauri capabilities. All adapters are thin.

## Evidence status

Implementation status is evidence-bound. The Rust engine and CLI subset are implemented on macOS with file storage; desktop/TUI parity, MongoDB, Windows/Linux, packaging, agent broker authorization, and independent security review evidence remain incomplete unless recorded in the feature specifications or handoff.
