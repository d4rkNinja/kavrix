# Desktop command contract

**Status:** target contract; implementation blocked pending ADR 0006 and Tauri spike.

## Rules

Every desktop operation is an explicit Tauri command with a typed request/response. There is no generic execution endpoint, no REST layer, no CLI subprocess for normal CRUD, and no business logic in TypeScript.

## Naming

Desktop command names are snake_case and must map explicitly to operation IDs in `docs/contracts/application-operations.md`. The Tauri command name normally matches the operation name unless an interface-specific composition is justified. Examples:

| Desktop command | Backing operation ID |
| --- | --- |
| `credential_create_simple` | `OP-CRED-001` |
| `credential_create_structured` | `OP-CRED-002` |
| `credential_list_search` | `OP-CRED-003` |
| `credential_show` | `OP-CRED-004` |
| `credential_reveal_field` | `OP-CRED-005` |
| `vault_list` | `OP-VAULT-002` |
| `vault_lock` | `OP-VAULT-007` |
| `policy_check` | `OP-POLICY-006` |
| `grant_create` | `OP-GRANT-001` |
| `activity_list` | `OP-ACT-001` |
| `backup_create` | `OP-DATA-007` |
| `session_status` | `OP-SESS-002` |
| `system_doctor` | `OP-SYS-003` |

Composite guided workflows may invoke multiple operations, but each privileged step still uses its backing operation. Names are finalized with implementation tasks and must be registered in the parity matrix.

## Security contract

- Capabilities explicitly allow each command.
- Rust validates/authorizes every privileged invocation.
- Secret-bearing responses require explicit reveal/copy authorization and are not emitted as events.
- Responses are redacted by default and serialized with stable camelCase or snake_case according to the generated/validated DTO contract.
- Errors use typed codes plus safe messages; no raw Rust panic/debug output reaches React.
- Cancellation and shutdown semantics are explicit for long-running operations.

## Frontend contract boundary

React contracts are generated from or validated against Rust DTOs. Convenience validation may improve forms but never substitutes for service validation. No plaintext persistence in browser storage/cache/log/crash/analytics systems.
