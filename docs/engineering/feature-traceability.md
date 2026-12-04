# Feature traceability matrix

This matrix is the navigation contract between product requirements, detailed specifications, contracts, implementation ownership, validation evidence, and migration compatibility. The authoritative status registry is `docs/product/feature-catalog.md`.

| Feature family | Feature IDs | Operation IDs | Specification | Operation contract | Owning implementation area | Compatibility evidence | Required validation evidence |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Credential management | `KAV-CRED-001`–`007`, `011`–`014` | `OP-CRED-001`–`OP-CRED-019` | `docs/features/credential-management.md`, `docs/features/credential-templates.md`, `docs/features/credential-custom-fields.md`, `docs/features/credential-field-protection.md` | `docs/contracts/credentials.md`, `docs/contracts/credential-fields.md`, `docs/contracts/templates.md` | `src/modules/credential/` | legacy structured/flat schemas and fixtures | service, migration, history, reveal authorization, interface parity |
| Folder management | `KAV-CRED-008` | `OP-FOLDER-001`–`OP-FOLDER-007`, `OP-CRED-009` | `docs/features/folder-management.md` | `docs/contracts/organization.md` | `src/modules/credential/folders/` | mandatory legacy context/service hierarchy; mapping owned by migration | hierarchy invariants, atomic moves, removal strategies, interface parity |
| Tag management | `KAV-CRED-009` | `OP-TAG-001`–`OP-TAG-008` | `docs/features/tag-management.md` | `docs/contracts/organization.md` | `src/modules/credential/tags/` | legacy freeform tag strings preserved as compatibility data | normalization/duplicate prevention, merge/remove atomicity, filtering parity |
| Secure notes | `KAV-CRED-010` | `OP-NOTE-001`–`OP-NOTE-008` | `docs/features/secure-notes.md` | `docs/contracts/secure-notes.md` | `src/modules/note/` | legacy item-embedded notes opaque/unmigrated; legacy note CLI shapes divergent | reveal/copy gating, inheritance enforcement, archival semantics, plaintext-lifetime review |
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
| Data management | `KAV-DATA-*` | `OP-DATA-001`–`OP-DATA-014` | `docs/features/data-management.md`, `docs/migration/organization-migration.md` (implemented subset) | same | transfer/backup/migration modules (`src/modules/migration/` for the organization subset) | backups/exports/sidecars/legacy fixtures | round-trip, rollback, conflict, archived-grant tests; organization migration: atomicity/idempotence/backup-verification evidence, restore workflow absent |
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
