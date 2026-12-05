# Application operation contracts

Application operations are interface-neutral business capabilities. Each operation has exactly one owning service. Operation IDs are stable for traceability; feature IDs remain the product requirement identifiers.

## Operation contract template

Every implementation task must expand the row for its operation into a complete contract containing:

- operation ID and feature ID;
- owning service/module;
- typed request and response;
- validation rules;
- authorization requirements;
- transaction boundary and expected-revision behavior;
- audit/activity event;
- error codes;
- cancellation behavior;
- interface availability and parity exceptions.

## Canonical operation registry

| Operation ID | Family | Operation | Feature IDs | Interfaces | Current status | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| `OP-CRED-001` | Credential | `credential_create_simple` | `KAV-CRED-001/003` | CLI/TUI/Desktop | Rust implemented subset | `kavrix add`/`credential create`/`item create` create template-bound and flat-projection credentials over `CredentialService`; macOS unit/integration evidence only; see [credentials.md](credentials.md) |
| `OP-CRED-002` | Credential | `credential_create_structured` | `KAV-CRED-001/004/005` | CLI/TUI/Desktop | Rust implemented subset | template-bound creation writes internal groups/`templateValues` via the same service; no second engine; see [credentials.md](credentials.md) and [templates.md](templates.md) |
| `OP-CRED-003` | Credential | `credential_list_search` | `KAV-CRED-001/009` | CLI/TUI/Desktop | Rust implemented subset | query/template/tags filter, sort, and offset/limit implemented in the service; CLI exposes pattern/template/limit/include-removed; tag filters and sort flags not yet exposed |
| `OP-CRED-004` | Credential | `credential_show` | `KAV-CRED-001/007` | CLI/TUI/Desktop | Rust implemented subset | masked details by default; `credential show`/`item show`/desktop `credential_get`/`metadata` over the same service |
| `OP-CRED-005` | Credential | `credential_reveal_field` | `KAV-CRED-007` | CLI/TUI/Desktop | Rust implemented subset | authorization-before-release and reveal policies enforced; reauthentication policy is stored but not yet evaluated; see [credential-fields.md](credential-fields.md) |
| `OP-CRED-006` | Credential | `credential_copy_field` | `KAV-CRED-007` | TUI/Desktop; CLI where platform appropriate | Rust implemented subset | plaintext is placed on the clipboard inside Rust via `ClipboardPort`; no composed adapter fails typed unsupported; explicit-empty copy is typed unsupported |
| `OP-CRED-007` | Credential | `credential_edit` | `KAV-CRED-001/006` | CLI/TUI/Desktop | Rust implemented subset | masked keep/replace/clear updates plus custom-field add/update/remove/reorder under expected-revision compare-and-write; custom fields use itemFields/itemValues |
| `OP-CRED-008` | Credential | `credential_rename` | `KAV-CRED-002` | CLI/TUI/Desktop | Rust implemented subset | `credential rename`/`mv` adapters; must not alter security bindings |
| `OP-CRED-009` | Credential | `credential_move` | `KAV-CRED-002/008` | CLI/TUI/Desktop | Rust implemented subset | atomic bulk moves (1–100 references) implemented in `FolderService::move_credentials` inside the single vault mutation; `mv` remains a rename-only compatibility adapter, not folder movement; see [organization.md](organization.md) |
| `OP-CRED-010` | Credential | `credential_remove` | `KAV-CRED-001` | CLI/TUI/Desktop | Rust implemented subset | non-permanent `deletedAt` tombstone requiring exact-name confirmation; permanent removal (`OP-CRED-011`) is not implemented |
| `OP-CRED-011` | Credential | `credential_permanently_remove` | `KAV-CRED-001` | CLI/Desktop advanced/TUI advanced | Not implemented | no permanent-removal route exists; tombstone remove only |
| `OP-CRED-012` | Credential | `credential_duplicate_check` | `KAV-CRED-013` | CLI/TUI/Desktop | Rust implemented subset | `has`/`duplicate_name_report`/desktop `credential_duplicate_check` report exact active-name matches only; the full conflict report is not implemented; never merge automatically |
| `OP-CRED-013` | Credential | `credential_history_list` | `KAV-CRED-012` | CLI/TUI/Desktop | Deferred | routes delegate to fail-closed `UNIMPLEMENTED` |
| `OP-CRED-014` | Credential | `credential_snapshot_show` | `KAV-CRED-012` | CLI/TUI/Desktop | Deferred | no snapshot surface exists |
| `OP-CRED-015` | Credential | `credential_snapshot_restore` | `KAV-CRED-012` | CLI/TUI/Desktop | Deferred | no snapshot surface exists |
| `OP-CRED-016` | Credential | `credential_template_list` | `KAV-CRED-005` | CLI/TUI/Desktop | Rust implemented | immutable 16-entry built-in registry only; no user-defined template persistence |
| `OP-CRED-017` | Credential | `credential_template_show` | `KAV-CRED-005` | CLI/TUI/Desktop | Rust implemented | schema/presentation metadata only; built-in registry authoritative |
| `OP-CRED-018` | Credential | `credential_generate_into` | `KAV-CRED-014/KAV-DEV-002` | CLI/TUI/Desktop | Deferred | `generate` delegates to fail-closed `UNIMPLEMENTED`; generated-secret storage is not wired |
| `OP-CRED-019` | Credential | `credential_template_validate` | `KAV-CRED-005/006` | CLI/TUI/Desktop | Rust implemented | side-effect-free draft validation via `validate_template_draft`; no template persistence |
| `OP-FOLDER-001` | Folder | `folder_create` | `KAV-CRED-008` | CLI/TUI/Desktop | Rust implemented subset | depth-5/sibling-uniqueness validation inside the vault mutation; macOS engine evidence only; see [organization.md](organization.md) |
| `OP-FOLDER-002` | Folder | `folder_list` | `KAV-CRED-008` | CLI/TUI/Desktop | Rust implemented subset | tri-state parent filtering (all/roots/children); secret-free metadata |
| `OP-FOLDER-003` | Folder | `folder_tree` | `KAV-CRED-008` | CLI/TUI/Desktop | Rust implemented subset | nested tree projection with live counts |
| `OP-FOLDER-004` | Folder | `folder_show` | `KAV-CRED-008` | CLI/TUI/Desktop | Rust implemented subset | id/exact/normalized/path reference resolution, fail-closed on ambiguity |
| `OP-FOLDER-005` | Folder | `folder_update` | `KAV-CRED-008` | CLI/TUI/Desktop | Rust implemented subset | masked patches with expected revision; name cannot be cleared |
| `OP-FOLDER-006` | Folder | `folder_move` | `KAV-CRED-008` | CLI/TUI/Desktop | Rust implemented subset | self-parent/cycle/depth/sibling-collision rejection |
| `OP-FOLDER-007` | Folder | `folder_remove` | `KAV-CRED-008` | CLI/TUI/Desktop | Rust implemented subset | four explicit strategies; recursive tombstones credentials and archives notes, confirmation-gated |
| `OP-TAG-001` | Tag | `tag_create` | `KAV-CRED-009` | CLI/TUI/Desktop | Rust implemented subset | NFKC+trim+lowercase normalized duplicate prevention; macOS engine evidence only; see [organization.md](organization.md) |
| `OP-TAG-002` | Tag | `tag_list` | `KAV-CRED-009` | CLI/TUI/Desktop | Rust implemented subset | optional query filter; usage counts are live metadata |
| `OP-TAG-003` | Tag | `tag_show` | `KAV-CRED-009` | CLI/TUI/Desktop | Rust implemented subset | id/exact/normalized reference resolution |
| `OP-TAG-004` | Tag | `tag_update` | `KAV-CRED-009` | CLI/TUI/Desktop | Rust implemented subset | masked name/color patches; name cannot be cleared |
| `OP-TAG-005` | Tag | `tag_assign` | `KAV-CRED-009` | CLI/TUI/Desktop | Rust implemented subset | resolve-or-create through `ensure_tag_ids`; 1–100 references; 100-tag per-credential bound fails closed |
| `OP-TAG-006` | Tag | `tag_unassign` | `KAV-CRED-009` | CLI/TUI/Desktop | Rust implemented subset | resolve-only; never creates definitions |
| `OP-TAG-007` | Tag | `tag_merge` | `KAV-CRED-009` | CLI/TUI/Desktop | Rust implemented subset | atomic association rewiring across credentials and notes; self-merge rejected |
| `OP-TAG-008` | Tag | `tag_remove` | `KAV-CRED-009` | CLI/TUI/Desktop | Rust implemented subset | in-use removal confirmation-gated; never deletes credentials/notes |
| `OP-NOTE-001` | Note | `note_create` | `KAV-CRED-010` | CLI/TUI/Desktop | Rust implemented subset | standalone or credential-attached; attached inheritance enforced; 1 MiB content bound; macOS engine evidence only; see [secure-notes.md](secure-notes.md) |
| `OP-NOTE-002` | Note | `note_list` | `KAV-CRED-010` | CLI/TUI/Desktop | Rust implemented subset | metadata-only; credential/folder/tag/pinned/query filters; pinned-first ordering |
| `OP-NOTE-003` | Note | `note_show` | `KAV-CRED-010` | CLI/TUI/Desktop | Rust implemented subset | metadata only; id-or-title resolution with ambiguity failure |
| `OP-NOTE-004` | Note | `note_reveal_content` | `KAV-CRED-010` | CLI/TUI/Desktop | Rust implemented subset | sensitive notes require explicit confirmation before content projection |
| `OP-NOTE-005` | Note | `note_copy_content` | `KAV-CRED-010` | TUI/Desktop | Rust implemented subset | clipboard port inside Rust after disclosure authorization; no CLI route yet; typed-unsupported without a clipboard adapter |
| `OP-NOTE-006` | Note | `note_update` | `KAV-CRED-010` | CLI/TUI/Desktop | Rust implemented subset | masked revisioned patches; sensitivity-downgrade confirmation; attached notes reject folder/tag patches |
| `OP-NOTE-007` | Note | `note_set_pinned` | `KAV-CRED-010` | CLI/TUI/Desktop | Rust implemented subset | presentation metadata only |
| `OP-NOTE-008` | Note | `note_remove` | `KAV-CRED-010` | CLI/TUI/Desktop | Rust implemented subset | archival (`archived_at`) with confirmation; no hard delete |
| `OP-VAULT-001` | Vault | `vault_create` | `KAV-VAULT-001/002` | CLI/TUI/Desktop | Legacy shipped; Rust scaffolded | independently encrypted vault |
| `OP-VAULT-002` | Vault | `vault_list` | `KAV-VAULT-002/005` | CLI/TUI/Desktop | Legacy shipped; Rust scaffolded | safe metadata summaries |
| `OP-VAULT-003` | Vault | `vault_show` | `KAV-VAULT-005` | CLI/TUI/Desktop | Legacy subsets shipped | no key material |
| `OP-VAULT-004` | Vault | `vault_select_default` | `KAV-VAULT-002` | CLI/TUI/Desktop | Legacy shipped | non-secret preference only |
| `OP-VAULT-005` | Vault | `vault_rename` | `KAV-VAULT-002` | CLI/TUI/Desktop | Legacy shipped | identity remains stable |
| `OP-VAULT-006` | Vault | `vault_remove` | `KAV-VAULT-002/008` | CLI/TUI/Desktop | Legacy destructive operations shipped | exact confirmation required |
| `OP-VAULT-007` | Vault | `vault_lock` | `KAV-VAULT-003` | CLI/TUI/Desktop | Planned precise cross-interface model | not equivalent to closing UI |
| `OP-VAULT-008` | Vault | `vault_unlock` | `KAV-VAULT-003` | CLI/TUI/Desktop | Legacy passphrase/key unlock exists; precise model planned | bounded key lifetime |
| `OP-VAULT-009` | Vault | `vault_inspect_integrity` | `KAV-VAULT-004` | CLI/TUI/Desktop | Legacy doctor/health shipped | includes revision/tamper evidence where applicable |
| `OP-VAULT-010` | Vault | `vault_count_credentials` | `KAV-VAULT-005` | CLI/TUI/Desktop | Legacy metadata subsets shipped | safe counts only |
| `OP-VAULT-011` | Vault | `database_destroy` | `KAV-VAULT-008` | hidden CLI | Rust implemented subset | authenticated file-backed entire-database/profile/artifact destruction; exact database/revision confirmations; MongoDB/TUI/desktop destruction unsupported |
| `OP-STOR-001` | Storage | `storage_initialize_default` | `KAV-STOR-001/004` | CLI/TUI/Desktop onboarding | Legacy shipped; Rust scaffolded | beginner path hides profile complexity |
| `OP-STOR-002` | Storage | `storage_profile_list` | `KAV-STOR-003` | CLI/TUI/Desktop advanced | Legacy shipped | redacted metadata only |
| `OP-STOR-003` | Storage | `storage_profile_show` | `KAV-STOR-003` | CLI/TUI/Desktop advanced | Legacy shipped | never display credential-bearing URI secrets |
| `OP-STOR-004` | Storage | `storage_profile_create` | `KAV-STOR-003` | CLI/TUI/Desktop advanced | Legacy shipped | strict validation |
| `OP-STOR-005` | Storage | `storage_profile_update` | `KAV-STOR-003` | CLI/TUI/Desktop advanced | Planned enhancement; legacy has add/list/use/status/remove but no distinct update command | expected registry revision |
| `OP-STOR-006` | Storage | `storage_profile_remove` | `KAV-STOR-003` | CLI/TUI/Desktop advanced | Legacy shipped | protected destructive semantics |
| `OP-STOR-007` | Storage | `storage_profile_select_default` | `KAV-STOR-003` | CLI/TUI/Desktop advanced | Legacy shipped | non-secret configuration |
| `OP-STOR-008` | Storage | `storage_check_connectivity` | `KAV-STOR-004` | CLI/TUI/Desktop | Legacy shipped | real backend evidence required |
| `OP-STOR-009` | Storage | `storage_validate_identity` | `KAV-STOR-004` | CLI/TUI/Desktop | Legacy shipped | database identity binding |
| `OP-STOR-010` | Storage | `storage_repair_preview` | `KAV-STOR-010/KAV-SYS-003` | CLI/TUI/Desktop | Legacy shipped | dry-run first |
| `OP-STOR-011` | Storage | `storage_repair_apply` | `KAV-STOR-010/KAV-SYS-003` | CLI/TUI/Desktop | Legacy shipped | never weakens ACL/TLS silently |
| `OP-STOR-012` | Storage | `storage_migrate_format` | `KAV-STOR-009/KAV-DATA-008` | CLI | Legacy db migrate shipped | backup and confirmation required |
| `OP-KEY-001` | Key | `key_verify_file` | `KAV-KEY-002` | CLI/TUI/Desktop advanced | Legacy shipped | strict armor and binding validation |
| `OP-KEY-002` | Key | `key_status` | `KAV-KEY-002` | CLI/TUI/Desktop advanced | Legacy shipped | redacted status |
| `OP-KEY-003` | Key | `key_copy_file` | `KAV-KEY-002` | CLI/TUI/Desktop advanced | Legacy shipped | protected destination |
| `OP-KEY-004` | Key | `key_rewrap_file` | `KAV-KEY-002` | CLI/TUI/Desktop advanced | Legacy shipped | not cryptographic rotation by itself |
| `OP-KEY-005` | Key | `key_change_passphrase` | `KAV-KEY-003` | CLI/TUI/Desktop | Legacy shipped | rewrap semantics must be explicit |
| `OP-KEY-006` | Key | `key_create_share_bootstrap` | `KAV-KEY-006` | CLI advanced | Legacy shipped | one-time bootstrap material |
| `OP-KEY-007` | Key | `key_use_share_bootstrap` | `KAV-KEY-005/006` | CLI advanced | Legacy shipped | whole-database access caveat |
| `OP-KEY-008` | Key | `key_replace_owner_from_recovery` | `KAV-KEY-007/KAV-REC-003` | CLI/TUI/Desktop advanced | Legacy shipped | explicit audited recovery operation |
| `OP-REC-001` | Recovery | `recovery_kit_create` | `KAV-REC-001` | CLI/TUI/Desktop | Legacy shipped | independent recovery passphrase |
| `OP-REC-002` | Recovery | `recovery_kit_verify` | `KAV-REC-001/004` | CLI/TUI/Desktop | Legacy shipped | binding verification |
| `OP-REC-003` | Recovery | `recovery_status` | `KAV-REC-001/002` | CLI/TUI/Desktop | Legacy shipped | slot state |
| `OP-REC-004` | Recovery | `recovery_revoke` | `KAV-REC-002` | CLI/TUI/Desktop advanced | Legacy shipped | final-slot protection |
| `OP-REC-005` | Recovery | `recovery_use` | `KAV-REC-003` | CLI/TUI/Desktop advanced | Legacy shipped | never silent; audit required |
| `OP-REC-006` | Recovery | `recovery_validate_file` | `KAV-REC-004` | CLI/TUI/Desktop advanced | Legacy shipped | strict format/binding validation |
| `OP-POLICY-001` | Policy | `policy_create` | `KAV-POLICY-001/009` | CLI/TUI/Desktop | Legacy shipped; presets planned | single evaluator-owned model |
| `OP-POLICY-002` | Policy | `policy_edit` | `KAV-POLICY-002` | CLI/TUI/Desktop | Planned enhancement | replacement semantics must be explicit |
| `OP-POLICY-003` | Policy | `policy_list` | `KAV-POLICY-001` | CLI/TUI/Desktop | Legacy shipped | redacted rules |
| `OP-POLICY-004` | Policy | `policy_show` | `KAV-POLICY-001` | CLI/TUI/Desktop | Legacy shipped | human and machine forms |
| `OP-POLICY-005` | Policy | `policy_remove` | `KAV-POLICY-001` | CLI/TUI/Desktop | Legacy shipped | check dependent references |
| `OP-POLICY-006` | Policy | `policy_check` | `KAV-POLICY-003` | CLI/TUI/Desktop | Legacy shipped | no decryption required |
| `OP-POLICY-007` | Policy | `policy_explain` | `KAV-POLICY-003` | CLI/TUI/Desktop | Legacy shipped | typed reasons |
| `OP-POLICY-008` | Policy | `policy_simulate` | `KAV-POLICY-003` | CLI/TUI/Desktop | Legacy shipped | dry-run decision |
| `OP-POLICY-009` | Policy | `policy_lint` | `KAV-POLICY-004` | CLI/TUI/Desktop advanced | Legacy shipped | dangerous/overbroad rule detection |
| `OP-POLICY-010` | Policy | `policy_diff` | `KAV-POLICY-004` | CLI/TUI/Desktop advanced | Legacy shipped | candidate comparison |
| `OP-POLICY-011` | Policy | `policy_suggest` | `KAV-POLICY-004` | CLI/TUI/Desktop | Legacy shipped | suggestions are not active authority |
| `OP-POLICY-012` | Policy | `policy_export` | `KAV-POLICY-005/KAV-DATA-004` | CLI/TUI/Desktop | Legacy 0.3.4 shipped | optional export |
| `OP-POLICY-013` | Policy | `policy_import_candidates` | `KAV-POLICY-005/KAV-DATA-004` | CLI/TUI/Desktop | Legacy 0.3.4 shipped | inert by default |
| `OP-POLICY-014` | Policy | `policy_review_candidates` | `KAV-POLICY-005` | CLI/TUI/Desktop | Legacy 0.3.4 shipped | explicit review workflow |
| `OP-POLICY-015` | Policy | `policy_activate_candidates` | `KAV-POLICY-005` | CLI/TUI/Desktop | Legacy 0.3.4 shipped | explicit activation only |
| `OP-GRANT-001` | Grant | `grant_create` | `KAV-GRANT-001/002` | CLI/TUI/Desktop | Legacy shipped | exact scope and constraints |
| `OP-GRANT-002` | Grant | `grant_list` | `KAV-GRANT-002/003` | CLI/TUI/Desktop | Legacy shipped | remaining uses visible |
| `OP-GRANT-003` | Grant | `grant_show` | `KAV-GRANT-002/003` | CLI/TUI/Desktop | Legacy shipped | redacted metadata |
| `OP-GRANT-004` | Grant | `grant_revoke` | `KAV-GRANT-002` | CLI/TUI/Desktop | Legacy shipped | live denial |
| `OP-GRANT-005` | Grant | `grant_consume` | `KAV-GRANT-005` | Internal service/broker | Legacy shipped | atomic; not a user interface operation |
| `OP-EXEC-001` | Execution | `execution_validate` | `KAV-EXEC-003/004` | CLI/TUI/Desktop | Legacy validation occurs during run; standalone validate planned | config and executable validation |
| `OP-EXEC-002` | Execution | `execution_dry_run` | `KAV-EXEC-003/005` | CLI/TUI/Desktop | Planned enhancement; legacy dry-run evidence is agent-specific, not a general run contract | no decryption/spawn |
| `OP-EXEC-003` | Execution | `execution_run` | `KAV-EXEC-001 through KAV-EXEC-008` | CLI primary; TUI/Desktop optional | Legacy shipped; Rust scaffolded | authorization before decrypt/spawn |
| `OP-EXEC-004` | Execution | `execution_explain_plan` | `KAV-EXEC-005/KAV-POLICY-003` | CLI/TUI/Desktop | Legacy policy explain subset; unified UX planned | shows authorization and injection plan redacted |
| `OP-AGENT-001` | Agent | `agent_config_validate` | `KAV-AGENT-001/008` | CLI/TUI/Desktop | Legacy shipped | strict project schema |
| `OP-AGENT-002` | Agent | `agent_config_dry_run` | `KAV-AGENT-008` | CLI/TUI/Desktop | Legacy shipped | no broker or child launch |
| `OP-AGENT-003` | Agent | `agent_run` | `KAV-AGENT-002` | CLI primary | Legacy shipped | launches agent without vault credentials |
| `OP-AGENT-004` | Agent | `agent_exec` | `KAV-AGENT-004` | Agent/broker protocol | Legacy shipped | named authorized operation request |
| `OP-AGENT-005` | Agent | `agent_broker_start` | `KAV-AGENT-003` | Internal CLI mode | Legacy shipped | same kavrix executable internal mode |
| `OP-AGENT-006` | Agent | `agent_session_list` | `KAV-AGENT-008` | CLI/TUI/Desktop | Planned enhancement; legacy broker lifecycle exists but no distinct public session-list command | safe metadata only |
| `OP-AGENT-007` | Agent | `agent_session_show` | `KAV-AGENT-008` | CLI/TUI/Desktop | Planned enhancement; legacy broker lifecycle exists but no distinct public session-show command | no broker tokens |
| `OP-AGENT-008` | Agent | `agent_session_revoke` | `KAV-AGENT-006/008` | CLI/TUI/Desktop | Planned enhancement; live stored denies exist but no distinct public broker-session revoke command | applies mid-session |
| `OP-SESS-001` | Session | `session_enable_os_unlock` | `KAV-SESS-002/005` | CLI/TUI/Desktop | Legacy shipped | native keychain integration |
| `OP-SESS-002` | Session | `session_status` | `KAV-SESS-003` | CLI/TUI/Desktop | Legacy shipped | safe provider/expiry metadata |
| `OP-SESS-003` | Session | `session_unlock_vault` | `KAV-SESS-001/002` | CLI/TUI/Desktop | Legacy partial; precise model planned | bounded lifetime |
| `OP-SESS-004` | Session | `session_lock_vault` | `KAV-SESS-001` | CLI/TUI/Desktop | Planned precise model | best-effort key destruction |
| `OP-SESS-005` | Session | `session_revoke` | `KAV-SESS-003` | CLI/TUI/Desktop | Legacy shipped | cross-process semantics must be explicit |
| `OP-SESS-006` | Session | `session_cleanup_profile_change` | `KAV-SESS-006` | Internal | Planned | profile/key invalidation cleanup |
| `OP-ACT-001` | Activity | `activity_list` | `KAV-ACT-001/005` | CLI/TUI/Desktop | Legacy list subsets; unified view planned | bounded pagination |
| `OP-ACT-002` | Activity | `activity_search` | `KAV-ACT-005` | CLI/TUI/Desktop | Planned enhancement | structured filters |
| `OP-ACT-003` | Activity | `activity_show` | `KAV-ACT-005` | CLI/TUI/Desktop | Planned enhancement | redacted detail |
| `OP-ACT-004` | Activity | `activity_export` | `KAV-ACT-005` | CLI/Desktop/TUI advanced | Planned enhancement | structured JSON export |
| `OP-ACT-005` | Activity | `activity_policy_view` | `KAV-ACT-005` | CLI/TUI/Desktop | Planned enhancement | policy-focused filtering |
| `OP-ACT-006` | Activity | `activity_agent_view` | `KAV-ACT-005` | CLI/TUI/Desktop | Planned enhancement | agent-focused filtering |
| `OP-DATA-001` | Data | `data_import_env` | `KAV-DATA-001` | CLI/TUI/Desktop | Legacy shipped | best-effort cleanup is not secure erasure |
| `OP-DATA-002` | Data | `data_import_archive` | `KAV-DATA-002` | CLI/TUI/Desktop | Legacy shipped | authenticated encrypted archive |
| `OP-DATA-003` | Data | `data_import_structured` | `KAV-DATA-003` | CLI/TUI/Desktop | Legacy 0.3.4 shipped | metadata/history rules apply |
| `OP-DATA-004` | Data | `data_export_selected` | `KAV-DATA-002/003` | CLI/TUI/Desktop | Legacy shipped | explicit selection and protection |
| `OP-DATA-005` | Data | `data_export_vault` | `KAV-DATA-002/003` | CLI/TUI/Desktop | Legacy shipped | complete vault export |
| `OP-DATA-006` | Data | `data_export_structured` | `KAV-DATA-003` | CLI/TUI/Desktop | Legacy 0.3.4 shipped | notes/metadata/supported snapshots |
| `OP-DATA-007` | Data | `backup_create` | `KAV-DATA-005` | CLI/TUI/Desktop | Legacy shipped | encrypted database backup |
| `OP-DATA-008` | Data | `backup_verify` | `KAV-DATA-005` | CLI/TUI/Desktop | Legacy shipped | authentication/binding validation |
| `OP-DATA-009` | Data | `backup_restore` | `KAV-DATA-005` | CLI/TUI/Desktop | Legacy shipped | explicit confirmation and rollback checks |
| `OP-DATA-010` | Data | `firewall_backup_create` | `KAV-DATA-006` | CLI/TUI/Desktop advanced | Legacy 0.3.4 shipped | includes sealed authorization sidecar |
| `OP-DATA-011` | Data | `firewall_backup_restore` | `KAV-DATA-006` | CLI/TUI/Desktop advanced | Legacy 0.3.4 shipped | discards archived grants |
| `OP-DATA-012` | Data | `migration_inspect` | `KAV-DATA-008` | CLI only | Rust implemented subset (combined) | `migrate preview` implements inspection and dry-run as one read-only command; no separate inspect command exists; see [organization-migration.md](../migration/organization-migration.md) |
| `OP-DATA-013` | Data | `migration_dry_run` | `KAV-DATA-008` | CLI only | Rust implemented subset (combined) | deterministic plan with conflict severities inside `migrate preview` |
| `OP-DATA-014` | Data | `migration_apply` | `KAV-DATA-008` | CLI only | Rust implemented subset | verified migration-scoped backup + explicit confirmation + atomic single-mutation apply + post-migration verification; file-store evidence only, no restore workflow |
| `OP-DEV-001` | Developer tools | `generate_password` | `KAV-DEV-001` | CLI/TUI/Desktop | Legacy shipped | explicit output/storage choice |
| `OP-DEV-002` | Developer tools | `generate_token` | `KAV-DEV-001` | CLI/TUI/Desktop | Legacy shipped | hex/base64url formats |
| `OP-DEV-003` | Developer tools | `generate_store_secret` | `KAV-DEV-002/KAV-CRED-014` | CLI/TUI/Desktop | Legacy shipped | direct encrypted storage |
| `OP-DEV-004` | Developer tools | `project_validate` | `KAV-DEV-003/004/005` | CLI/TUI/Desktop | Legacy validation occurs during run/agent workflows; standalone validate planned | strict schema validation |
| `OP-DEV-005` | Developer tools | `project_explain` | `KAV-DEV-003/004/005` | CLI/TUI/Desktop | Planned enhancement; legacy dry-run evidence is execution/agent-specific | references only, no secrets |
| `OP-DEV-006` | Developer tools | `frames_describe` | `KAV-DEV-006` | CLI | Implemented in Rust foundation | stdin-frame introspection |
| `OP-ONB-001` | Onboarding | `onboarding_status` | `KAV-ONB-001` | CLI/TUI/Desktop | In implementation | existing/incomplete installation detection without secrets |
| `OP-ONB-002` | Onboarding | `onboarding_defaults` | `KAV-ONB-001` | CLI/TUI/Desktop | In implementation | platform-specific non-secret defaults |
| `OP-ONB-003` | Onboarding | `onboarding_validate_storage` | `KAV-ONB-001` | CLI/TUI/Desktop | In implementation | storage/path/TLS/name validation |
| `OP-ONB-004` | Onboarding | `onboarding_test_connection` | `KAV-ONB-001` | CLI/TUI/Desktop | In implementation | connectivity and transaction capability; URI secret only in request |
| `OP-ONB-005` | Onboarding | `onboarding_validate_passphrase` | `KAV-ONB-001` | CLI/TUI/Desktop | In implementation | shared master/recovery passphrase validation |
| `OP-ONB-006` | Onboarding | `onboarding_validate_vault` | `KAV-ONB-001` | CLI/TUI/Desktop | In implementation | first-vault metadata validation |
| `OP-ONB-007` | Onboarding | `onboarding_validate_recovery` | `KAV-ONB-001` | CLI/TUI/Desktop | In implementation | protected recovery destination and independent passphrase validation |
| `OP-ONB-008` | Onboarding | `onboarding_preview` | `KAV-ONB-001` | CLI/TUI/Desktop | In implementation | full sanitized preflight and initialization plan |
| `OP-ONB-009` | Onboarding | `onboarding_initialize` | `KAV-ONB-001` | CLI/TUI/Desktop | In implementation | verified initialization with progress and cancellation boundaries |
| `OP-ONB-010` | Onboarding | `onboarding_inspect_incomplete` | `KAV-ONB-001` | CLI/TUI/Desktop | In implementation | non-destructive incomplete-setup reconciliation guidance |
| `OP-SYS-001` | System | `system_init` | `KAV-SYS-001` | CLI/TUI/Desktop onboarding | Legacy shipped; Rust scaffolded | guided onboarding |
| `OP-SYS-002` | System | `system_status` | `KAV-SYS-002` | CLI/TUI/Desktop | Legacy status subsets; unified status planned | safe metadata |
| `OP-SYS-003` | System | `system_doctor` | `KAV-SYS-002` | CLI/TUI/Desktop | Legacy shipped | redacted diagnostics |
| `OP-SYS-004` | System | `system_repair_preview` | `KAV-SYS-003` | CLI/TUI/Desktop | Legacy shipped | dry-run preview |
| `OP-SYS-005` | System | `system_repair_apply` | `KAV-SYS-003` | CLI/TUI/Desktop | Legacy shipped | explicit apply |
| `OP-SYS-006` | System | `system_preferences_get` | `KAV-SYS-004` | TUI/Desktop; CLI optional | Legacy TUI subset | non-secret preferences |
| `OP-SYS-007` | System | `system_preferences_update` | `KAV-SYS-004` | TUI/Desktop; CLI optional | Legacy TUI subset | theme/reduced motion |
| `OP-SYS-008` | System | `system_version` | `KAV-SYS-005` | CLI/TUI/Desktop | Implemented for Rust package version | compatibility version reporting remains migration work |
| `OP-SYS-009` | System | `system_update_check` | `KAV-SYS-006` | CLI/TUI/Desktop | Planned replacement | native authenticity verification required |
| `OP-SYS-010` | System | `system_shutdown` | `KAV-SYS-007` | TUI/Desktop/internal | Planned | best-effort cleanup |
| `OP-UI-001` | Interfaces | `ui_launch_tui` | `KAV-UI-002` | CLI | Legacy TUI shipped in Ink; Ratatui rewrite planned | interactive terminal only |
| `OP-UI-002` | Interfaces | `ui_launch_desktop` | `KAV-UI-003/005` | CLI/desktop launcher | Implemented for onboarding shell; production/platform evidence incomplete | must not activate in non-interactive use |


## Expanded operation contracts

### `OP-VAULT-011` — `database_destroy`

- **Owning service:** `VaultService` (`src/modules/vault/service.rs`); CLI code is only input/output adaptation.
- **Feature/interface:** `KAV-VAULT-008`; hidden `kavrix destroy` CLI only. TUI and desktop must not expose destruction until they use this same typed service operation.
- **Typed inputs:** an already authenticated unlock in the invoking service instance; optional configuration-directory identity; repeatable artifact paths; exact database and revision confirmation strings. The passphrase is collected only by the interface's normal protected input path and is never part of the confirmation request.
- **Preview response:** profile/database/vault identifiers, current database revision, vault count, storage target, exact deletion scope, validated recovery artifacts, warnings, and the two required confirmation strings. Interfaces must display or otherwise supply this preview before confirmation.
- **Validation and authorization:** owner authentication must already have succeeded. Only file-backed database containers are supported. Explicit artifacts are bounded in count and path shape, must be regular protected files, and must parse as Kavrix owner/share key armor or recovery-kit metadata bound to the same database. Unknown, malformed, foreign, or missing custom recovery artifacts fail closed before deletion. At least one same-database recovery kit must be explicitly supplied or automatically discovered by the bounded owner-key-directory naming rules.
- **Confirmation:** exact `DESTROY <databaseId>` and exact `DELETE REVISION <revision>`. Both are revalidated after the database transition/mutation locks are acquired. A revision change therefore prevents deletion.
- **Concurrency/transaction boundary:** the database transition lock and file-container mutation lock serialize against cooperating Kavrix database mutations. The profile registry mutation uses the registry lock. Multi-file destruction is not a single atomic transaction: all scope is validated before the first delete, deletion is best-effort in the validated scope, and partial failure is reported truthfully rather than rolled back or hidden.
- **Deletion scope:** encrypted database file, owner key, revision anchors, validated same-database key/share/recovery artifacts and adjacent anchors, cooperating lock artifacts, and the selected profile registration. If the registry becomes empty, its file/lock and an empty configuration directory are removed. Other profiles are never removed.
- **Postcondition:** in-memory unlocked owner/database authority is cleared after deletion begins, including partial cleanup failure. A complete receipt reports deleted/remaining artifact paths and profile/registry/config-directory cleanup facts without secrets.
- **Audit/activity:** no audit event is currently emitted because the audit/activity application surface is not implemented. This is an explicit gap, not a claim of audit coverage.
- **Errors:** authentication failure, validation/unsupported storage, confirmation required, revision/lock conflict, malformed registry/artifact, storage failure, or ambiguous partial destruction. Error output must not echo passphrases or artifact contents.
- **Cancellation/platform evidence:** there is no rollback or crash-recovery transaction across independently deleted files. Current black-box evidence is macOS file-backed only; MongoDB, Windows, Linux, TUI, and desktop behavior are unsupported or unproven.

## Shared invariants

1. Requests are strongly typed and validated at the service boundary.
2. Secret inputs use approved secret containers and approved input channels only.
3. Mutations define exact transaction/locking boundaries.
4. Security decisions happen before decrypt/reveal/spawn.
5. Responses are redacted by default.
6. Audit behavior is part of the operation contract, not interface decoration.
7. TUI/Desktop convenience validation never replaces Rust validation.
8. Internal service operations such as `grant_consume` and `agent_broker_start` are not public user workflows merely because they have operation IDs.

## Current implementation state

The current Rust implementation has real shared-service onboarding operations for the declared KAV-ONB-001 scope, the `kavrix frames` introspection workflow, package version output, and a substantial credential-surface implementation: `CredentialService` backs the CLI credential/template/vault/item/field adapters, the Ratatui TUI credential manager, and the desktop `credential_*`/`template_*` IPC. OP-CRED-013/014/015/018/009/011 and the remaining non-credential operations remain deferred or fail closed as `UNIMPLEMENTED`. This registry is a target contract and implementation index, not evidence that every listed operation currently works; credential evidence is macOS-only and the full gate sweep is pending rerun.

## Project/environment/usage operation note (2026-12-04)

Shared operation implementations now exist for project lifecycle, dynamic environment lifecycle, direct/credential-reference variables, dotenv import, environment comparison/validation, typed managed execution, usage listing/statistics/detail, and encrypted execution timeline persistence. Interface adapters must consume those shared operations; they must not implement parallel vault mutation, dotenv parsing, credential-resolution, or process-lifecycle rules.
