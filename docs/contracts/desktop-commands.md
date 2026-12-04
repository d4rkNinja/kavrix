# Desktop command contract

**Status:** implementation contract. Onboarding commands are implemented through typed Tauri IPC with build-time least-privilege ACL integration; production embedded-runtime, packaging, and non-macOS evidence remain incomplete. The credential/template workspace is now also implemented as typed IPC (`credential_*`, `template_*`) behind per-command capabilities, consumed by `desktop/frontend/src/features/credentials/`; evidence is jsdom/raw-IPC probe level only.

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
| `credential_field_add` / `credential_field_update` / `credential_field_remove` / `credential_field_reorder` | `OP-CRED-007` field facets |
| `template_list` / `template_get` / `template_validate` | `OP-CRED-016`/`OP-CRED-017`/`OP-CRED-019` |
| `template_create` / `template_update` / `template_remove` | typed unsupported (`UnsupportedTemplatePersistence`); deliberate unsupported result, not success |

Target command names not yet implemented include history/snapshot, generation-into, permanent remove, and folder operations. The table below lists onboarding commands plus representative target names for families not yet wired:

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
| `onboarding_validate_passphrase` | `OP-ONB-005` |
| `onboarding_validate_vault` | `OP-ONB-006` |
| `onboarding_validate_recovery` | `OP-ONB-007` |
| `onboarding_preview` | `OP-ONB-008` |
| `onboarding_initialize` | `OP-ONB-009` |
| `onboarding_inspect_incomplete` | `OP-ONB-010` |

`onboarding_cancel_initialization` is an interface control-plane command for requesting cancellation of an in-flight initialization. It does not itself prove cancellation; the authoritative initialize response remains decisive.

Composite guided workflows may invoke multiple operations, but each privileged step still uses its backing operation. Names are finalized with implementation tasks and must be registered in the parity matrix.


`onboarding_pick_directory` and `onboarding_pick_file` are explicit presentation-only helper commands for native picker invocation. They return only a user-selected path string or `null`; they perform no validation authority, grant no filesystem capability to the webview, and do not map to a business operation ID.

## Security contract

- Capabilities explicitly allow each command.
- Rust validates/authorizes every privileged invocation.
- Secret-bearing responses require explicit reveal/copy authorization and are not emitted as events.
- Responses are redacted by default and serialized with stable camelCase or snake_case according to the generated/validated DTO contract.
- Errors use typed codes plus safe messages; no raw Rust panic/debug output reaches React.
- Cancellation and shutdown semantics are explicit for long-running operations.

## Frontend contract boundary

React contracts are generated from or validated against Rust DTOs. Convenience validation may improve forms but never substitutes for service validation. No plaintext persistence in browser storage/cache/log/crash/analytics systems.
