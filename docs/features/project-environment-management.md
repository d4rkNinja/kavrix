# Project and environment management

## Purpose

Projects are peer vault collections alongside credentials. A project groups dynamic execution environments; an environment groups variables whose values are either vault-encrypted direct values or stable references to credential fields. The feature exists so users can bind a project and one or more environments to managed execution without copying secrets into shell commands, project files, process arguments, logs, or shell history.

## Existing implementation status

Implemented in the Rust engine: additive encrypted vault schema version 4 project collections, nested stable environment records, project/environment validation and revisioned mutation, direct values, credential references, strict dotenv parsing/import, environment comparison and validation, and bounded non-secret environment revision history. CLI, Ratatui, and desktop interfaces all drive the same shared Rust services: the CLI exposes the full CRUD/import/compare/validate/history/execution routes, the TUI has a Projects workspace with the same workflow set, and the desktop has typed IPC for the same operations plus a React presentation layer. Desktop runtime behavior is frontend-test-backed (mock services), not verified against a live Tauri backend, and this is not a verified cross-platform release feature.

## Proposed improvements

Complete authenticated agent execution; implement stored policies, grants, approvals, sessions, and broker integration; add migration tooling that can deliberately transform legacy `projectContexts` only after a reviewed compatibility decision; extend testing to MongoDB, Windows, Linux, packaging, live Tauri runtime, and interactive terminal capture evidence.

## User journeys

A developer creates a project, creates development/staging/production environments, imports a reviewed `.env` file, replaces selected direct values with credential references, validates all references, compares environments, and runs a child process with one or more ordered environments. A second journey duplicates a project for experimentation while intentionally stripping direct values. A third journey inspects revision history and usage evidence after execution.

## Business rules

Project and environment names are trimmed Unicode names, normalized with NFKC plus lowercase for uniqueness. IDs are immutable opaque IDs. Project and vault names do not form a path hierarchy with credential folders. Direct variables are plaintext only inside the decrypted vault payload and are protected at rest by the existing authenticated vault envelope. Credential references store credential ID, field key, and revision metadata, never the referenced secret. Ordered multi-environment resolution rejects duplicate effective variable names fail-closed. Credential references enforce the underlying field's reveal policy. Project/environment deletion is refused when usage or execution history still references the record.

## Domain entities

`ProjectRecord` owns project metadata, default environment selection, nested environments, revision, and timestamps. `EnvironmentRecord` owns variables and bounded non-secret revision history. `EnvironmentVariableRecord` owns name, sensitivity, requiredness, description, revision, timestamps, and either direct value or credential reference source. Legacy `projectContexts` remain compatibility data in the encrypted payload and are not product Projects.

## Request and response contracts

Shared services accept typed project/environment requests and return typed summaries, details, mutation receipts, comparison reports, validation reports, import previews, and mutation receipts. CLI JSON uses camelCase projections with project/environment/vault revisions. Desktop IPC wraps typed request objects and validates typed responses. No response contains direct variable values or referenced secret values.

## Validation

Validation covers unique opaque IDs, canonical timestamps, safe revision ranges, name/description/icon/color bounds, unique normalized project names, unique case-insensitive environment names per project, unique case-insensitive variable names per environment, environment variable-name syntax, direct/reference mutual exclusivity, reference existence and non-deleted state, default-environment referential integrity, and payload-wide collection bounds. Malformed encrypted payloads fail closed on unlock and mutation.

## CLI

- **CLI** Implemented routes include `project init/create/list/show/edit/rename/remove/duplicate/default-environment`, `env create/list/show/edit/rename/remove/clone/compare/validate`, `env import preview/apply`, `env variable add/update/remove/list`, `env show --variables/--history`, and managed `run` binding with `--dry-run`, ordered `-e` layering, `--timeout-ms`, and fail-closed `--agent`/`--secret` behavior. `project init` currently behaves as validated creation rather than a complete interactive scaffold.

## TUI

- **TUI** The Ratatui interface has a `[ Credentials ] [ Projects ]` workspace switcher plus a shared Usage view. The Projects workspace supports project/environment/variable CRUD, credential-field references, `.env` import preview/strategies, comparison, validation, revision history, and a managed-run builder backed by the same `ProjectService`, `EnvironmentService`, and `ExecutionService` as the CLI. Switching workspaces drops revealed plaintext, dialogs, and staged import buffers.

## Desktop

- **Desktop** The React/Tauri desktop exposes a two-segment vault mode switcher and a Projects workspace over typed IPC: project/environment CRUD, variable editing with direct values or credential-field references, `.env` import with authoritative preview and conflict strategies, comparison, validation, revision history, and an execution builder that runs through `ExecutionService`. A global Usage screen adds filters, paginated executions, detail timelines, and statistics. Desktop behavior is verified by frontend typecheck/lint/tests/build with mock services; live Tauri runtime evidence is still missing.

## Service dependencies

`ProjectService` and `EnvironmentService` compose over `CredentialService` read/mutation ports. Credential-reference resolution reuses credential projection/reveal enforcement. `ExecutionService` composes project, environment, and usage services. Interface adapters must not duplicate normalization, authorization, parsing, or encrypted mutation rules.

## Edge cases

Missing or renamed credential references produce validation failures and execution fails closed. Credential deletion is tombstoned, so references become invalid rather than resolving stale values. Duplicate imports support skip/overwrite/fail. Duplicate effective names across merged environments are execution conflicts. Deleting projects or environments referenced by immutable usage history is refused rather than corrupting authenticated referential validation. Empty direct values are valid only when explicitly stored.

## Compatibility considerations

Vault schema version 4 is additive; old vault payloads without the new collections parse through serde defaults. New vaults written as version 4 require the updated reader because payload authentication explicitly accepts schema versions 1 through 4. Legacy project contexts remain readable compatibility data but are not silently migrated. Existing credential `EnvironmentMap` fields are unrelated compatibility field types and are not converted automatically.

## Acceptance criteria

Projects/environments persist across lock/unlock; direct values never appear in CLI/IPC responses or usage metadata; credential references enforce reveal policy; dotenv interpolation is rejected; malformed input fails closed; ordered execution injects the correct environment and mirrors child exit status; usage records contain no plaintext secrets; deletion never corrupts encrypted payload validation; compatibility vaults still unlock.

## Test scenarios

Required scenarios include black-box project creation and reload, direct and referenced variables, unconfirmed and confirmed sensitive references, `.env` malformed/duplicate/interpolation inputs, skip/overwrite/fail imports, comparison and validation output, redacted captured output, child nonzero exit propagation, timeout/output-limit behavior, concurrent vault mutation conflict behavior, old schema-version payload parsing, storage canary scans, CLI/TUI/desktop parity, MongoDB and cross-platform execution evidence.
