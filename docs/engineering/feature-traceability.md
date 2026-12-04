# Feature traceability matrix

This matrix is the navigation contract between product requirements, detailed specifications, contracts, implementation ownership, validation evidence, and migration compatibility. The authoritative status registry is `docs/product/feature-catalog.md`.

| Feature family | Feature IDs | Operation IDs | Specification | Operation contract | Owning implementation area | Compatibility evidence | Required validation evidence |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Credential management | `KAV-CRED-*` | `OP-CRED-001`–`OP-CRED-018` | `docs/features/credential-management.md` | `docs/contracts/application-operations.md` | `src/modules/credential/` | legacy structured/flat schemas and fixtures | service, migration, history, reveal authorization, interface parity |
| Vault management | `KAV-VAULT-*` | `OP-VAULT-001`–`OP-VAULT-010` | `docs/features/vault-management.md` | same | `src/modules/vault/` | multi-vault database containers | vault lifecycle, destructive confirmation, lock semantics |
| Storage management | `KAV-STOR-*` | `OP-STOR-001`–`OP-STOR-012` | `docs/features/storage-management.md` | same | `src/modules/storage/` + infrastructure adapters | profiles, file/MongoDB formats | real filesystem and transaction-capable MongoDB integration |
| Cryptography | `KAV-CRYPTO-*` | internal crypto ports; no direct user operation IDs | `docs/features/cryptography.md` | same + `docs/security/cryptographic-formats.md` | crypto infrastructure | legacy source/test vectors | known-answer/tamper/context-swap/canary tests |
| Key management | `KAV-KEY-*` | `OP-KEY-001`–`OP-KEY-008` | `docs/features/key-management.md` | same | key module + key-file infrastructure | portable/share key files | armor, binding, protected path, negative tests |
| Recovery management | `KAV-REC-*` | `OP-REC-001`–`OP-REC-006` | `docs/features/recovery-management.md` | same | recovery module | recovery kit/slot artifacts | recovery use/revoke/restore/rollback tests |
| Policy management | `KAV-POLICY-*` | `OP-POLICY-001`–`OP-POLICY-015` | `docs/features/policy-management.md` | same | policy module | legacy policy records and CLI behavior | decision matrix, deny precedence, import activation |
| Grants/access | `KAV-GRANT-*` | `OP-GRANT-001`–`OP-GRANT-005` | `docs/features/access-management.md` | same | access/grant module | legacy grants/audit behavior | atomic consumption/concurrency/restore tests |
| Secure execution | `KAV-EXEC-*` | `OP-EXEC-001`–`OP-EXEC-004` | `docs/features/execution-management.md` | same | execution module + process infrastructure | child/exit/output behavior | real child-process, redaction, bounds, platform tests |
| AI agents | `KAV-AGENT-*` | `OP-AGENT-001`–`OP-AGENT-008` | `docs/features/agent-management.md` | same | agent/broker module + IPC/process infrastructure | project configs/broker behavior | broker auth/budget/queue/live-deny tests |
| Sessions | `KAV-SESS-*` | `OP-SESS-001`–`OP-SESS-006` | `docs/features/session-management.md` | same | session module + keychain infrastructure | session-unlock artifacts | native keychain/expiry/revocation tests |
| Activity | `KAV-ACT-*` | `OP-ACT-001`–`OP-ACT-006` | `docs/features/activity-management.md` | event contracts | activity/audit module | legacy audit formats | sanitization, retention, export, query tests |
| Data management | `KAV-DATA-*` | `OP-DATA-001`–`OP-DATA-014` | `docs/features/data-management.md` | same | transfer/backup/migration modules | backups/exports/sidecars/legacy fixtures | round-trip, rollback, conflict, archived-grant tests |
| Developer tools | `KAV-DEV-*` | `OP-DEV-001`–`OP-DEV-006` | `docs/features/developer-tools.md` | CLI/application contracts | generator/project module | generation/stdin/output/exit contracts | generation statistical shape, frame, JSON/exit tests |
| System management | `KAV-SYS-*` | `OP-SYS-001`–`OP-SYS-010` | `docs/features/system-management.md` | same | system/onboarding/diagnostics | legacy onboarding/doctor/update evidence | diagnostics, repair dry-run, packaging/update tests |
| Onboarding | `KAV-ONB-001` | `OP-ONB-001`–`OP-ONB-010` plus desktop cancellation control | `docs/features/onboarding.md` | `docs/contracts/onboarding.md`, `docs/contracts/desktop-commands.md` | `src/modules/onboarding/`, `src/commands/init/`, `src/infrastructure/ipc/tauri.rs` | `compat/fixtures/onb001` legacy-generated onboarding fixture family | local CLI/engine evidence, development-context WebKit IPC, cancellation/fixture tests; MongoDB/platform/publication matrix incomplete |
| Interfaces | `KAV-UI-*` | `OP-UI-001`–`OP-UI-002` | `docs/features/interface-parity.md` | CLI/TUI/desktop contracts | `commands`, `presentation` | legacy CLI/TUI behavior | parity matrix, IPC security, terminal lifecycle tests |

## Traceability rules

- Every implementation task references at least one feature ID.
- Every contract references owning feature IDs.
- Every validation record references feature IDs and evidence limits.
- Every compatibility deviation references the legacy inventory and the target feature spec.
- Feature status changes require matching evidence; compilation alone is insufficient.
