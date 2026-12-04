# Feature catalog

**Status:** authoritative feature registry

Registry statuses use the exact lifecycle vocabulary in `rules/00-source-of-truth.md`. The evidence columns are not lifecycle statuses: “Legacy shipped” means evidence in the pinned 0.3.4 implementation, while “Scaffolded” means only parser/service-boundary registration exists in Rust. Detailed requirements live in `docs/features/`.

| Feature ID | Area | Capability | Legacy evidence | Current Rust evidence | Registry status | Target disposition |
| --- | --- | --- | --- | --- | --- | --- |
| `KAV-CRED-001` | Credential management | Credential create/read/update/remove | Legacy shipped | Implemented end to end over `CredentialService` on CLI, TUI, and desktop IPC on macOS; Rust library/blackbox tests, clippy, documentation/boundary checks, and frontend typecheck/lint/test/build pass in the final local sweep; cross-platform, live-webview, packaging, and independent-review evidence incomplete | Implemented | Existing compatibility + simplified target |
| `KAV-CRED-002` | Credential management | Credential rename/move | Legacy shipped | Implemented via `credential_rename` on all three interfaces (`mv`, `credential rename`, `item rename`, IPC); same verification scope as KAV-CRED-001 | Implemented | Existing |
| `KAV-CRED-003` | Credential management | Simple flat name/value compatibility | Legacy shipped | Implemented for `add`/`get`-style flat name+value flows via the `generic-secret` template adapter; same verification scope as KAV-CRED-001 | Implemented | Existing compatibility |
| `KAV-CRED-004` | Credential management | Multi-field structured credentials | Legacy shipped | Implemented: template-bound multi-field create/read/update and `credential field *`/`field *` operations on all interfaces; same verification scope as KAV-CRED-001 | Implemented | Existing + simplified |
| `KAV-CRED-005` | Credential management | Unified credential templates | Legacy internal schema; incomplete user workflow | Implemented for the 16-entry built-in registry: `template list`/`show`/`validate`, dynamic forms in TUI/desktop; user-defined template persistence deliberately returns typed `TEMPLATE_UNSUPPORTED` | Implemented | Built-in registry; user templates deferred |
| `KAV-CRED-006` | Credential management | Custom typed fields | Legacy schema and field command support subset | Implemented: custom typed fields add/edit/remove/reorder with masked-update semantics on all interfaces; same verification scope as KAV-CRED-001 | Implemented | Existing + enhancement |
| `KAV-CRED-007` | Credential management | Sensitive/non-sensitive classification and field reveal | Legacy schema + field policy support | Implemented: reveal/copy policies enforced per field on all interfaces; CLI `--reveal`, TUI reveal overlay, desktop typed reveal; clipboard release via `ClipboardPort` | Implemented | Existing + enhancement |
| `KAV-CRED-008` | Credential management | Optional folders | Legacy mandatory context/service hierarchy | Implemented end to end over `FolderService` on CLI (`folder *`, `credential move`, list filters), TUI (tree pane, folder/mark workflows), and desktop IPC/React sidebar on macOS; engine integration tests, TUI state/palette tests, and jsdom frontend tests pass in piecewise runs; CLI black-box, raw-IPC probe, cross-interface parity, interactive-session, cross-platform, and full-sweep evidence incomplete; no clean full gate sweep exists on the current tree yet | Implemented | Existing + simplified target |
| `KAV-CRED-009` | Credential management | Tags/search/sorting/filtering | Legacy schema/TUI subset | Implemented: managed vault-scoped tag definitions (`TagService` create/list/show/update/assign/unassign/merge/remove) with normalization, usage counts, and match-any/all filtering on all three interfaces, plus query/template filtering and sorting from the prior milestone; legacy freeform tags remain compatibility display data; same piecewise verification scope as KAV-CRED-008 | Implemented | Existing + simplification |
| `KAV-CRED-010` | Credential management | Encrypted/pinned notes | Legacy shipped | Implemented: unified standalone/credential-attached secure notes (`NoteService`) with plain/markdown formats, sensitive-default reveal/copy confirmation, revisioned masked updates, pinning, and archival removal on all three interfaces; legacy item-embedded notes preserved opaquely but not yet projected or migrated; legacy-shaped `note add` remains fail-closed; same piecewise verification scope as KAV-CRED-008 | Implemented | Existing + unified enhancement |
| `KAV-CRED-011` | Credential management | Expiration and rotation metadata | Legacy item schema | Partially implemented: `expires_at`/`rotation_interval_days` are stored, projected, and editable via the service and CLI (`--expires-at`, `--rotate-days`, clear flags); first-class rotation workflows (`lastRotatedAt`/`lastVerifiedAt`) remain metadata-only | In progress | Planned first-class exposure |
| `KAV-CRED-012` | Credential management | Bounded authenticated version history/restore | Legacy 0.3.4 shipped snapshots | Scaffolded | Existing | Existing |
| `KAV-CRED-013` | Credential management | Duplicate detection/overwrite handling | Legacy shipped subsets | Implemented: `duplicate_name_report` backs `has`/pre-create checks and `credential duplicate` requires `--authorized` on all interfaces; same verification scope as KAV-CRED-001 | Implemented | Existing |
| `KAV-CRED-014` | Credential management | Secure generation into credential | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-VAULT-001` | Vault management | Multiple independently encrypted vaults | Legacy shipped | Implemented in the Rust database-container engine: vaults have independent wrapped roots and payload encryption; CLI and desktop lifecycle adapters implemented for the current subset; TUI lifecycle absent | In progress | Existing |
| `KAV-VAULT-002` | Vault management | Vault create/list/rename/remove/select/default | Legacy shipped | Implemented through `VaultService` and `db vault *` CLI plus desktop IPC/React for list/create/select-default/rename/remove; legacy top-level surface remains compatibility-scoped and TUI workflow absent | In progress | Existing |
| `KAV-VAULT-003` | Vault management | Vault lock/unlock semantics | Legacy passphrase/key behavior; TUI cache locking | Not implemented | Planned | Planned explicit model |
| `KAV-VAULT-004` | Vault management | Vault integrity inspection | Legacy doctor/health shipped | Scaffolded | Existing | Existing |
| `KAV-VAULT-005` | Vault management | Safe metadata summaries/counts | Legacy status/list subsets | Implemented for the credential-scoped subset: `vault status`/`list` and the credential-list status header emit secret-free profile/database/vault identifiers and counts; broader vault-inspection surfaces remain scaffolded | Implemented | Existing + enhancement |
| `KAV-VAULT-006` | Vault management | Independent vault root keys | Legacy shipped in crypto | Implemented: vault roots are independently generated, wrapped under the database root, and rebound through authenticated vault envelopes | Implemented | Existing |
| `KAV-VAULT-007` | Vault management | Vault-level authorization configuration | Legacy executionPolicy in payload | Not implemented | Existing | Existing + default decision |
| `KAV-VAULT-008` | Vault management | Protected destructive operations | Legacy shipped for vault/db removal/destroy | Vault removal implemented with exact-name confirmation, fresh revision precondition, active/default/final-vault rejection, and transactional catalog+document deletion; hidden CLI `destroy` implements authenticated file-backed entire-database/profile/artifact destruction with exact confirmations and black-box evidence; MongoDB, TUI, desktop, and legacy v2 destroy parity remain absent | In progress | Existing |
| `KAV-STOR-001` | Storage management | Encrypted local-file storage default | Legacy shipped | Implemented for database containers through `FileDatabaseStore`, protected filesystem publication, onboarding, credential/vault operations, CLI evidence on macOS; cross-platform evidence incomplete | In progress | Existing |
| `KAV-STOR-002` | Storage management | Direct zero-knowledge MongoDB storage | Legacy shipped | Adapter and transaction port implemented with memory-backend unit coverage and prior onboarding loopback evidence; new profile/workflow live replica-set evidence incomplete | In progress | Existing |
| `KAV-STOR-003` | Storage management | Named storage profiles/default selection | Legacy shipped | Implemented subset: version-2 `profiles.json` list/status/select/remove/register-existing plus additional-profile initialization over shared onboarding; CLI and desktop IPC/React implemented; TUI and schema-v1 legacy registry compatibility absent | In progress | Existing advanced feature |
| `KAV-STOR-004` | Storage management | Database initialization/connectivity/identity binding | Legacy shipped | Implemented subset: initialization is shared with onboarding; key-file/database identity is authenticated during profile registration; structural status and connectivity ping exposed on CLI/desktop; authenticated database-wide verification/repair incomplete | In progress | Existing |
| `KAV-STOR-005` | Storage management | Encrypted private catalog | Legacy shipped | Implemented for vault labels/catalog entries through authenticated database catalog operations used by vault lifecycle; independent feature verification still being consolidated | In progress | Existing |
| `KAV-STOR-006` | Storage management | Atomic transactions/expected revisions | Legacy shipped | Implemented in storage ports and vault create/delete/rename paths with expected revisions; local integration evidence exists, live MongoDB replica-set evidence for all new paths incomplete | In progress | Existing |
| `KAV-STOR-007` | Storage management | Rollback/fork detection anchors | Legacy shipped | Initialization writes/verifies HMAC revision anchors and onboarding read-back checks them; ongoing database revision/fork enforcement across all workflows remains incomplete | In progress | Existing |
| `KAV-STOR-008` | Storage management | Remote TLS validation policy | Legacy shipped | Implemented in storage transport validation/profile registration/ping paths: remote plaintext rejected unless explicit insecure opt-in; loopback exception preserved | Implemented | Existing |
| `KAV-STOR-009` | Storage management | Storage format migrations | Legacy db migrate shipped | Scaffolded | Existing | Existing + simplification migration |
| `KAV-STOR-010` | Storage management | Cross-platform protected paths | Legacy shipped with platform caveats | macOS owner-only protected-file implementation and tests exist; Windows/native cross-platform evidence absent | In progress | Existing |
| `KAV-CRYPTO-001` | Cryptography | XChaCha20-Poly1305 authenticated encryption | Legacy shipped | Implemented in shared Rust crypto/database envelope paths; final cross-interface evidence pending | Implemented | Existing compatibility requirement |
| `KAV-CRYPTO-002` | Cryptography | Argon2id passphrase derivation | Legacy shipped | Implemented with bounded persisted parameter validation | Implemented | Existing |
| `KAV-CRYPTO-003` | Cryptography | HKDF-SHA-256 domain separation | Legacy shipped | Implemented for supported database/key/anchor domains | Implemented | Existing |
| `KAV-CRYPTO-004` | Cryptography | HMAC-SHA-256 revision anchors | Legacy shipped | Implemented exact comparison/publication with cooperating-process transition locking; distributed commit/anchor atomicity remains limited | In progress | Existing |
| `KAV-CRYPTO-005` | Cryptography | SHA-256 executable fingerprints | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-CRYPTO-006` | Cryptography | Independent database/vault/item key hierarchy | Legacy shipped | Database and independent vault hierarchy implemented; item/firewall key hierarchy is future scope | Implemented | Existing |
| `KAV-CRYPTO-007` | Cryptography | Key wrapping and versioned envelopes | Legacy shipped | Implemented for supported owner/database/vault envelopes | Implemented | Existing |
| `KAV-CRYPTO-008` | Cryptography | Secret zeroization/redaction and constant-time comparison | Legacy best effort; Rust SecretBytes exists | Partial foundation | Existing | Existing + improvement |
| `KAV-KEY-001` | Key management | Owner key creation/protected key files | Legacy shipped | Implemented through onboarding/shared key-file codecs/protected filesystem | Implemented | Existing |
| `KAV-KEY-002` | Key management | Key-file verification/status/copy/rewrap | Legacy shipped | Implemented in centralized KeyService; interface evidence pending final gates | Implemented | Existing |
| `KAV-KEY-003` | Key management | Passphrase changes vs key rotation distinction | Legacy behavior documented | Implemented as explicit rewrap-not-rotation semantics in service/output/docs | Implemented | Existing documentation requirement |
| `KAV-KEY-004` | Key management | Key-to-database binding | Legacy shipped | Implemented through exact armor/profile/database/slot binding checks | Implemented | Existing |
| `KAV-KEY-005` | Key management | Whole-database share keys | Legacy shipped | Version-2 whole-database share creation implemented with explicit caveats | Implemented | Existing with caveats |
| `KAV-KEY-006` | Key management | One-time share-key bootstrap | Legacy shipped | Implemented first-use exact comparison/create-only anchor/consumption with transition locking; distributed atomicity caveat remains | In progress | Existing |
| `KAV-KEY-007` | Key management | Recovery-based owner-key replacement | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-REC-001` | Recovery management | Recovery kit create/verify/status | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-REC-002` | Recovery management | Recovery slots/revocation/final-slot protection | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-REC-003` | Recovery management | Owner access recovery | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-REC-004` | Recovery management | Independent recovery passphrases/files/binding | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-REC-005` | Recovery management | Protected recovery destinations/instructions | Legacy shipped | Scaffolded | Existing | Existing + UX enhancement |
| `KAV-REC-006` | Recovery management | No silent ownership recovery or grant resurrection | Legacy firewall recovery behavior | Not implemented | Existing | Existing invariant |
| `KAV-POLICY-001` | Policy management | Policy create/list/show/remove | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-POLICY-002` | Policy management | Policy edit | Not a distinct legacy public command; create replaces | Not implemented | Planned | Planned enhancement |
| `KAV-POLICY-003` | Policy management | Policy check/explain/simulate | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-POLICY-004` | Policy management | Policy lint/diff/suggest | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-POLICY-005` | Policy management | Inert imported candidates/activation | Legacy 0.3.4 shipped | Scaffolded | Existing | Existing |
| `KAV-POLICY-006` | Policy management | Executable/hash/argv/working-directory rules | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-POLICY-007` | Policy management | TTL/max uses/confirmation/reveal/deny rules | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-POLICY-008` | Policy management | Required-policy mode | Legacy 0.3.4 shipped | Not implemented | Existing | Existing; secure default decision |
| `KAV-POLICY-009` | Policy management | Beginner policy presets | Absent as guided presets | Not implemented | Planned | Planned enhancement |
| `KAV-POLICY-010` | Policy management | Field-level policy binding | Legacy canonical field references | Not implemented | Existing | Existing + stable-ID enhancement |
| `KAV-GRANT-001` | Grant management | Temporary credential/field grants | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-GRANT-002` | Grant management | Grant create/list/show/revoke | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-GRANT-003` | Grant management | Expiration/max-use/remaining-use tracking | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-GRANT-004` | Grant management | Exact command/operation/executable restrictions | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-GRANT-005` | Grant management | Atomic usage consumption/concurrency protection | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-GRANT-006` | Grant management | Approval/audited outcomes | Legacy audit support | Not implemented | Existing | Existing + enhancement |
| `KAV-EXEC-001` | Secure execution | Run external applications shell-free | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-EXEC-002` | Secure execution | Multiple credential/field injection | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-EXEC-003` | Secure execution | Environment mappings/project configs | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-EXEC-004` | Secure execution | Executable resolution/hash verification | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-EXEC-005` | Secure execution | Pre-execution policy/grant evaluation/confirmation | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-EXEC-006` | Secure execution | Child lifecycle/signals/exit codes/time/output bounds | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-EXEC-007` | Secure execution | Secret redaction and sanitized audit | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-EXEC-008` | Secure execution | Cross-platform script restrictions | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-AGENT-001` | AI agent management | Named agent configurations | Legacy project config shipped | Scaffolded | Existing | Existing |
| `KAV-AGENT-002` | AI agent management | Launch agents without vault credentials | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-AGENT-003` | AI agent management | Local authorization broker/session token | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-AGENT-004` | AI agent management | Named permission/per-operation authorization | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-AGENT-005` | AI agent management | Credential/field permissions/command allowlists | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-AGENT-006` | AI agent management | Session usage budgets/live denies | Legacy 0.3.4 shipped | Not implemented | Existing | Existing |
| `KAV-AGENT-007` | AI agent management | Concurrent bounded queues/rate/timeouts | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-AGENT-008` | AI agent management | Dry-run/config validation/lifecycle/cleanup | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-AGENT-009` | AI agent management | Sanitized agent audit | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-SESS-001` | Session management | Interactive vault unlock/explicit lock | Legacy partial; TUI lock behavior | Not implemented | Planned | Planned precise model |
| `KAV-SESS-002` | Session management | OS-backed session unlock | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-SESS-003` | Session management | Session status/revocation/expiration | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-SESS-004` | Session management | Idle and absolute unlock timeouts | Legacy TUI behavior | Not implemented | Existing | Existing + cross-interface enhancement |
| `KAV-SESS-005` | Session management | Native keychain integration | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-SESS-006` | Session management | Profile-change/application-exit cleanup | Legacy TUI subset | Not implemented | Planned | Planned |
| `KAV-SESS-007` | Session management | Broker session distinction | Legacy broker exists | Not implemented | Existing | Existing documentation requirement |
| `KAV-ACT-001` | Activity management | Unified activity interface over audit engine | Legacy audit CLI/TUI | Scaffolded | Existing | Existing + terminology enhancement |
| `KAV-ACT-002` | Activity management | Credential/reveal/authorization/grant events | Legacy runtime audit shipped | Not implemented | Existing | Existing |
| `KAV-ACT-003` | Activity management | Agent/execution/confirmation events | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-ACT-004` | Activity management | Session/recovery/configuration events | Legacy partial | Not implemented | Planned | Planned enhancement |
| `KAV-ACT-005` | Activity management | Activity list/search/filter/details/export | Legacy list/json subset | Scaffolded | Planned | Planned enhancement |
| `KAV-ACT-006` | Activity management | Bounded sanitized authenticated retention | Legacy encrypted 512-event ring/sidecar | Not implemented | Existing | Existing |
| `KAV-DATA-001` | Data management | .env import | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-DATA-002` | Data management | Encrypted archive import/export | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-DATA-003` | Data management | Structured export/import and metadata transfer | Legacy 0.3.4 shipped | Scaffolded | Existing | Existing |
| `KAV-DATA-004` | Data management | Optional inert policy export/import activation | Legacy 0.3.4 shipped | Scaffolded | Existing | Existing |
| `KAV-DATA-005` | Data management | Encrypted database backup/verify/restore | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-DATA-006` | Data management | Firewall-state backup/restore discarding grants | Legacy 0.3.4 shipped | Scaffolded | Existing | Existing |
| `KAV-DATA-007` | Data management | Conflict detection/overwrite/atomic import | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-DATA-008` | Data management | Legacy format migration | Legacy db migrate shipped | Scaffolded | Existing | Existing + credential simplification migration |
| `KAV-DATA-009` | Data management | Best-effort source-file cleanup | Legacy import env support | Scaffolded | Existing | Existing with honest deletion limits |
| `KAV-DEV-001` | Developer tools | Password/token generation formats/classes/length | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-DEV-002` | Developer tools | Direct encrypted secret storage | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-DEV-003` | Developer tools | Project configuration discovery/validation | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-DEV-004` | Developer tools | Environment secret mappings/project policies | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-DEV-005` | Developer tools | Agent permission configuration | Legacy shipped | Not implemented | Existing | Existing |
| `KAV-DEV-006` | Developer tools | Dry-run/machine-readable output/stdin frames/exit codes | Legacy shipped | Partial scaffold | Existing | Existing |
| `KAV-DEV-007` | Developer tools | CI/CD integration documentation | Partial legacy docs | Not implemented | Planned | Planned enhancement |
| `KAV-ONB-001` | Onboarding | First-run onboarding and verified initial setup | Legacy shipped | Implemented for local CLI and desktop initialization on macOS with shared-engine validation, legacy onboarding fixture coverage, black-box CLI subprocess evidence, raw-IPC webview probes, incomplete-artifact inspection, and a passing final macOS gate sweep; prior live loopback MongoDB replica-set initialization passed but was not rerun in the final sweep; full MongoDB matrix, Windows/non-macOS behavior, packaging, visual/accessibility verification, real production React UI interaction, and final security review remain incomplete | In progress | Existing + cross-interface simplification |
| `KAV-SYS-001` | System management | Guided onboarding/default vault creation | Legacy shipped | Implemented under the dedicated `KAV-ONB-001` family; this entry remains a compatibility/index entry | Existing | Existing + simplification |
| `KAV-SYS-002` | System management | System diagnostics/doctor/connectivity/integrity | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-SYS-003` | System management | Safe repair/dry-run repair previews | Legacy shipped | Scaffolded | Existing | Existing |
| `KAV-SYS-004` | System management | Application preferences/theme/reduced motion | Legacy TUI subset | Not implemented | Existing | Existing + cross-interface enhancement |
| `KAV-SYS-005` | System management | Version information | Legacy shipped | Implemented for package version | Existing | Existing |
| `KAV-SYS-006` | System management | Native distribution/update authenticity | Legacy npm-only update | Scaffolded | Planned | Planned replacement |
| `KAV-SYS-007` | System management | Secure application shutdown | Legacy partial | Not implemented | Planned | Planned |
| `KAV-UI-001` | Interfaces | Clap CLI compatibility surface | Legacy shipped | 166 executable routes are registered; credential/template/vault/item/field, organization/migration, security/key, and public auth lifecycle subsets are implemented while the remaining routes are scaffolded and fail closed | Existing | Existing + simplified adapters |
| `KAV-UI-002` | Interfaces | Ratatui TUI | Legacy Ink TUI; no Ratatui | Implemented subset: `kavrix tui` credential manager over `CredentialService` — list/search/show/create via template picker, field add/update, reveal overlay, clipboard copy, duplicate, tombstone remove, idle lock; rename, field remove/reorder, and metadata editing are not yet exposed; macOS unit evidence only | In progress | Planned rewrite |
| `KAV-UI-003` | Interfaces | Tauri/React desktop | Absent | Single-package desktop onboarding shell integrated under ADR 0006/0007 with typed onboarding IPC; macOS raw-IPC webview probe evidence only; no production React UI visual, packaging, or non-macOS evidence | In progress | Frontend scaffold accepted; desktop onboarding shell integrated; production/platform evidence incomplete |
| `KAV-UI-004` | Interfaces | Shared application-service interface parity | Legacy CLI/TUI shared ports partly | Onboarding service shared by CLI and desktop adapters; `CredentialService` is shared by CLI, TUI, and desktop credential IPC; automated parity-matrix evidence does not exist | In progress | Planned invariant |
| `KAV-UI-005` | Interfaces | Desktop typed IPC/least privilege | Absent | Implemented for the onboarding command set and the credential/template command set (`credential_*`/`template_*` in `src/infrastructure/ipc/credential.rs`): typed DTOs, zeroizing secret transport fields, build-time least-privilege ACL with explicit per-command permissions, event-listen-only capability; jsdom/raw-IPC probe evidence only; CSP/navigation/production/non-macOS enforcement evidence incomplete | In progress | Planned |
| `KAV-UI-006` | Interfaces | TUI command palette/themes/accessibility | Legacy shipped in Ink | Not implemented | Existing | Existing behavior to preserve/adapt |

## Registry rules

- IDs are permanent and must not be reused.
- Every implementation task references at least one ID.
- Verification status is updated only with evidence recorded in the feature specification or release evidence.
- Capabilities absent from legacy but required by the product vision are marked planned enhancement, never implied to be legacy behavior.
