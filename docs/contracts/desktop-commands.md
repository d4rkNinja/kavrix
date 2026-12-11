# Desktop command contract

**Status:** implementation contract. Onboarding commands are implemented through typed Tauri IPC with build-time least-privilege ACL integration; production embedded-runtime, packaging, and non-macOS evidence remain incomplete. The credential/template workspace is now also implemented as typed IPC (`credential_*`, `template_*`) behind per-command capabilities, consumed by `desktop/frontend/src/features/credentials/`; evidence is jsdom/raw-IPC probe level only. Project, environment, execution, and usage commands are registered behind per-command capabilities in `src/infrastructure/ipc/project.rs`; desktop UI and runtime evidence for this family is tracked in the feature specifications.

## Rules

Every desktop operation is an explicit Tauri command with a typed request/response. There is no generic execution endpoint, no REST layer, no CLI subprocess for normal CRUD, and no business logic in TypeScript.

## Naming

Desktop command names are snake_case and must map explicitly to operation IDs in `docs/contracts/application-operations.md`. The Tauri command name normally matches the operation name unless an interface-specific composition is justified. Names are finalized with implementation tasks and must be registered in the parity matrix.

Implemented credential/template command names currently registered in `src/infrastructure/ipc/credential.rs` (service-facet names, not 1:1 operation names; mapping below is approximate until the parity matrix is updated):

| Desktop command | Backing operation / service facet |
| --- | --- |
| `credential_unlock` / `credential_lock` / `credential_status` | invocation-scoped access plane over `CredentialService::unlock/lock/status` (nearest family `OP-SESS-*`; no 1:1 operation ID) |
| `credential_list` | `OP-CRED-003` subset |
| `credential_vaults` | `OP-VAULT-002` subset |
| `credential_get` / `credential_metadata` | `OP-CRED-004` |
| `credential_duplicate_check` | `OP-CRED-012` subset (exact active-name matches only) |
| `credential_create` | `OP-CRED-001`/`OP-CRED-002` |
| `credential_update` | `OP-CRED-007` (masked keep/replace/clear plus ordered field values) |
| `credential_rename` | `OP-CRED-008` |
| `credential_remove` | `OP-CRED-010` (tombstone; permanent removal unsupported) |
| `credential_duplicate` | `OP-CRED-001` duplicate facet |
| `credential_reveal_field` / `credential_copy_field` | `OP-CRED-005`/`OP-CRED-006` |
| `folder_create` / `folder_list` / `folder_tree` / `folder_get` / `folder_update` / `folder_move` / `folder_remove` | `OP-FOLDER-001`–`OP-FOLDER-007` |
| `tag_create` / `tag_list` / `tag_get` / `tag_update` / `tag_assign` / `tag_unassign` / `tag_merge` / `tag_remove` | `OP-TAG-001`–`OP-TAG-008` |
| `credential_move` / `credential_bulk_move` | `OP-CRED-009` |
| `note_create` / `note_list` / `note_list_for_credential` / `note_get_metadata` / `note_update` / `note_pin` / `note_unpin` / `note_remove` | `OP-NOTE-001`/`OP-NOTE-002`/`OP-NOTE-003`/`OP-NOTE-006`/`OP-NOTE-007`/`OP-NOTE-008` |
| `note_reveal_content` / `note_copy_content` | `OP-NOTE-004`/`OP-NOTE-005` |
| `credential_field_add` / `credential_field_update` / `credential_field_remove` / `credential_field_reorder` | `OP-CRED-007` field facets |
| `template_list` / `template_get` / `template_validate` | `OP-CRED-016`/`OP-CRED-017`/`OP-CRED-019` |
| `template_create` / `template_update` / `template_remove` | typed unsupported (`UnsupportedTemplatePersistence`); deliberate unsupported result, not success |


## Security and key-management commands

Implemented typed Tauri commands in `src/infrastructure/ipc/security.rs` and `src/infrastructure/ipc/key.rs`:

| Desktop command | Backing operation / shared service |
| --- | --- |
| `security_status` | `OP-KEY-002` structural security/key status through `SecurityService::status` |
| `security_inspect` | security inspection composition through `SecurityService::inspect` |
| `security_verify` | active integrity verification through `SecurityService::verify_integrity` / `KeyService::verify` |
| `security_crypto_information` | fixed cryptographic-suite inspection through `SecurityService::crypto_information` |
| `security_integrity_status` | read-only unauthenticated integrity state through `SecurityService::status`; explicitly `not-run` for active verification |
| `key_status` | `OP-KEY-002` / `KeyService::status` |
| `key_verify` | `OP-KEY-001` / `KeyService::verify` |
| `key_change_passphrase` | `OP-KEY-004`/`OP-KEY-005` / `KeyService::change_passphrase` |
| `key_recovery_reset` | `OP-KEY-008` / `KeyService::reset_passphrase_with_recovery` |
| `key_copy_protected` | `OP-KEY-003` / `KeyService::copy_protected_key` |
| `key_create_share` | `OP-KEY-006` / `KeyService::create_share_key` |

Transport rules for this family: camelCase `deny_unknown_fields` DTOs, bounded paths/profile identifiers, zeroizing passphrase/MongoDB URI transport fields, `spawn_blocking` for Argon2id work, per-command ACL permissions, no secret-bearing events, and explicit confirmation booleans for rewrap, same-authority copy/overwrite, and whole-database share access, and recovery-authenticated owner replacement. Raw mock-runtime IPC probes cover success, malformed/unknown fields, confirmation denial, remote-origin ACL denial, and secret-canary absence; they are not production embedded-webview or cross-platform evidence.

Target command names not yet implemented include history/snapshot, generation-into, and permanent remove. The table below lists onboarding commands plus representative target names for families not yet wired:

| Desktop command | Backing operation ID |
| --- | --- |
| `credential_create_simple` | `OP-CRED-001` |
| `credential_create_structured` | `OP-CRED-002` |
| `credential_list_search` | `OP-CRED-003` |
| `credential_show` | `OP-CRED-004` |
| `vault_list` | `OP-VAULT-002` |
| `vault_lock` | `OP-VAULT-007` |
| `policy_check` | `OP-POLICY-006` |
| `grant_create` | `OP-GRANT-001` |
| `activity_list` | `OP-ACT-001` |
| `backup_create` | `OP-DATA-007` |
| `session_status` | `OP-SESS-002` |
| `system_doctor` | `OP-SYS-003` |
| `onboarding_status` | `OP-ONB-001` |
| `onboarding_defaults` | `OP-ONB-002` |
| `onboarding_validate_storage` | `OP-ONB-003` |
| `onboarding_test_connection` | `OP-ONB-004` |
| `onboarding_generate_passphrase` | `OP-ONB-005` support |
| `onboarding_validate_passphrase` | `OP-ONB-005` |
| `onboarding_validate_vault` | `OP-ONB-006` |
| `onboarding_validate_recovery` | `OP-ONB-007` |
| `onboarding_preview` | `OP-ONB-008` |
| `onboarding_initialize` | `OP-ONB-009` |
| `onboarding_inspect_incomplete` | `OP-ONB-010` |

`onboarding_cancel_initialization` is an interface control-plane command for requesting cancellation of an in-flight initialization. It does not itself prove cancellation; the authoritative initialize response remains decisive.

Composite guided workflows may invoke multiple operations, but each privileged step still uses its backing operation. Names are finalized with implementation tasks and must be registered in the parity matrix.


`onboarding_pick_directory` and `onboarding_pick_file` are explicit presentation-only helper commands for native picker invocation. They return only a user-selected path string or `null`; they perform no validation authority, grant no filesystem capability to the webview, and do not map to a business operation ID. `onboarding_pick_file` accepts optional mode `open` or `save`; omitted mode remains backward-compatible `save` behavior.

## Organization command transport notes

Organization adapters live in `src/infrastructure/ipc/organization.rs` over a shared `DesktopOrganizationState` bundling `FolderService`/`TagService`/`NoteService`. All transports use camelCase `deny_unknown_fields` structs with explicit bounds (ids ≤ 128 bytes, names ≤ 256, colors ≤ 64, descriptions ≤ 1,024, bulk moves 1–100 references, list limits 1–100):

- Folder create/update/move/remove mirror the service request shapes; `folder_remove` carries `strategy` (`empty`/`move-contents-to-parent`/`move-contents-to-root`/`recursive`) plus `confirmed`; `folder_update` carries masked patch objects.
- `credential_move` moves one credential by reference; `credential_bulk_move` accepts 1–100 credential references with optional per-credential expected revisions and a nullable `targetFolder` (null = vault root).
- Tag assign/unassign accept 1–100 tag references; merge carries source/target references plus the source's expected revision.
- `note_create` accepts `credentialId` (attached) or `folderId`/`tags` (standalone), `format`, `sensitivity`, `pinned`, and content as a zeroizing secret transport field; `note_update` uses masked patches with `confirmSensitivityDowngrade`; `note_reveal_content`/`note_copy_content` carry a `confirmed` boolean enforced by the sensitivity gate. `note_list_for_credential` is a single typed request `{ vaultId, credential }` — the credential-scoped facet of `OP-NOTE-002`, not a separate operation.
- Note list/metadata responses are secret-free. The reveal response is the narrow exception; it is never emitted as an event and is rendered only in explicit reveal UI. Raw-IPC probe evidence for this family does not exist yet — parity is documented from source and jsdom contract tests, not runtime probes.

## Security contract

- Capabilities explicitly allow each command.
- Rust validates/authorizes every privileged invocation.
- Secret-bearing responses require explicit reveal/copy authorization and are not emitted as events.
- Responses are redacted by default and serialized with stable camelCase or snake_case according to the generated/validated DTO contract.
- Errors use typed codes plus safe messages; no raw Rust panic/debug output reaches React.
- Cancellation and shutdown semantics are explicit for long-running operations.

## Frontend contract boundary

React contracts are generated from or validated against Rust DTOs. Convenience validation may improve forms but never substitutes for service validation. No plaintext persistence in browser storage/cache/log/crash/analytics systems.

## Project, environment, execution, and usage IPC

Registered typed Tauri commands in `src/infrastructure/ipc/project.rs`, backed by the shared `ProjectService`, `EnvironmentService`, `ExecutionService`, and `UsageService`:

| Desktop command | Backing service facet |
| --- | --- |
| `project_list` / `project_get` / `project_create` | `ProjectService::list/get/create` |
| `project_update` / `project_remove` / `project_duplicate` | `ProjectService::update/remove/duplicate` (duplicates metadata and credential references; direct values are not copied unless explicitly authorized) |
| `project_set_default_environment` | `ProjectService::set_default_environment` |
| `environment_list` / `environment_get` / `environment_create` | `EnvironmentService::list/get/create`; `environment_get` includes bounded revision-history summaries |
| `environment_update` / `environment_remove` / `environment_clone` | `EnvironmentService::update_metadata/remove/clone_environment` |
| `environment_import_preview` / `environment_import` | `EnvironmentService::preview_dotenv_import/import_dotenv` with `conflictStrategy` `reject` (default) / `skip` / `replace` |
| `environment_compare` / `environment_validate` | `EnvironmentService::compare/validate` |
| `environment_variable_add` / `environment_variable_update` / `environment_variable_remove` | `EnvironmentService::add_variable/update_variable/remove_variable` |
| `execution_run` | `ExecutionService::run_managed` |
| `usage_list` / `usage_stats` / `usage_get_execution` / `usage_trace` | `UsageService::list_events`/`list_executions`/`statistics`/`get_execution` |

Transport rules for this family: camelCase `deny_unknown_fields` request structs; optional `vaultId`; bounded project/environment/variable references; dotenv content at most 1 MiB; zeroizing direct-value transport; `spawn_blocking` for all vault reads and mutations. Responses contain identifiers, revisions, counts, source kinds, comparison/validation outcomes, and execution metadata only. They never contain direct environment values or referenced credential values. The `execution_run` response is the narrow exception for captured child output, which is returned only after control-character sanitization and bounded capture; it is not persisted in usage records.

Mutation responses return `{ projectId, environmentId, environmentRevision, vaultRevision }` (or the project equivalent) so the frontend can reconcile revisions. Removal responses additionally return `removed: true`. Import responses return `added`/`updated`/`skipped` counts. No generic decrypted-environment endpoint exists, and no unrestricted process-control endpoint exists.

## Application update IPC

Registered typed Tauri commands in `src/infrastructure/ipc/updater.rs`, backed by the official Tauri updater plugin rather than a frontend-local update implementation:

| Desktop command | Backing operation |
| --- | --- |
| `updater_status` | Read the current update state, installed version/build metadata, progress counters, installer restart behavior, and active desktop-managed execution count |
| `updater_check` | Query the configured HTTPS update endpoint and compare versions using the official updater |
| `updater_download` | Download the checked update once and verify its signature before exposing install state; redownloading the same checked artifact is a typed conflict |
| `updater_install` | Re-verify the exact downloaded bytes and hand installation to the platform updater after explicit user intent |
| `updater_restart` | Restart the application after installation only on platforms whose updater install operation returns and reaches `restart-required` state |

Transport and security rules: these commands carry no secrets, vault paths, credentials, environment values, or private key material. Duplicate concurrent check/download/install operations fail with typed conflict errors. Install and restart are refused while desktop-managed executions are active. The updater plugin performs cryptographic signature verification; Kavrix does not implement its own package cryptography. Updater errors are mapped to sanitized categories so filesystem paths, endpoint implementation details, and installer internals are not exposed to the webview. Update progress events are metadata-only and are not authoritative operation results.

Platform lifecycle rule: on Windows the official updater plugin launches the NSIS installer and then exits the current process; `updater_install` therefore does not normally return to the webview. `updater_status` exposes `installerRestartBehavior: "automatic"` on Windows and the interface must explain that the verified installer closes and reopens Kavrix rather than presenting a dead post-install restart button. On platforms where install returns and a restart is required, status exposes `installerRestartBehavior: "manual"` with `restartRequired: true`, and `updater_restart` is the explicit action.

## External link opening

External About/changelog links use the official `tauri-plugin-opener` click interceptor and its `plugin:opener|open_url` command; Kavrix does not add a custom shell-open endpoint. The production capability grants `opener:allow-open-url` only for the exact HTTPS project, documentation, maintainer, issue, release, security, and website URLs enumerated in `desktop/capabilities/default.json`. `open_path`, `reveal_item_in_dir`, arbitrary URLs, non-default helper programs, shell execution, filesystem access, and remote network APIs are not granted. The scope is defense in depth around operating-system link opening; it does not fetch remote content into the webview or weaken the CSP/navigation boundary.
