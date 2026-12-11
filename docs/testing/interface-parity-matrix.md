# Interface parity matrix

Operation-level evidence for INT-013. Statuses use the task vocabulary:
**Implemented and verified**, **Implemented but not fully verified**,
**Partially implemented**, **Blocked**, **Not implemented**.

Evidence date: 2026-12-11 (Windows host, `main-rust` branch). Methods:
mechanical IPC registry diff (Rust defined vs split `generate_handler!`
routers vs `build.rs` manifest vs capabilities vs frontend call sites), full
test suites (444 lib + 18 CLI black-box + 2 organization parity + 555
frontend), installed release-binary CLI onboarding/verification, and a real
production Windows WebView2 unlock/About/opener smoke. Live MongoDB,
Linux/macOS runtime, full business-webview workflow, visual resizing, and
interactive PTY evidence remain unavailable (see
`end-to-end-verification.md`).

## Engine → interface matrix

| Feature | Rust Engine | CLI | Tauri IPC | Desktop | TUI | Persistence | Verified |
|---|---|---|---|---|---|---|---|
| Onboarding / init | OnboardingService | `init` | 14 `onboarding_*` commands | Onboarding screens | n/a (CLI-guided) | File + MongoDB adapters | Implemented and verified (Windows release-binary non-interactive CLI lifecycle + 53 adapter tests; desktop via raw-IPC probes + jsdom; no PTY automation) |
| Credential CRUD + fields | CredentialService (3153-line service) | `add/get/ls/edit/rm/mv`, `credential *`, `field *` | 17 `credential_*` | Credentials workspace | Full TUI screens | Encrypted vault payload, revision-checked | Implemented and verified (black-box + live CLI; desktop/TUI test suites) |
| Credential reveal/copy | Service reveal policy | `get` masked default, explicit reveal | `credential_reveal_field`, `credential_copy_field` | SensitiveValue reveal/copy | Masked reveal overlay, clipboard port | Audit/usage events | Implemented and verified |
| Credential history | History service | `item history list/show/restore` | via credential service | History UI | TUI history | Versioned records | Implemented but not fully verified (restore confirmation path) |
| Templates | Template service | `template *` | Not exposed as `template_*` IPC in the current registry | No independent desktop template-management workflow verified | TUI template names | Vault payload | Partially implemented: CLI/TUI/service evidence exists, but the old desktop-template parity claim was stale and must not be cited |
| Folders / tags / move | FolderService, TagService | `folder *`, `tag *` | 15 org commands | Organization sidebar/dialogs | TUI tree/tags screens | Vault payload | Implemented and verified (parity tests) |
| Secure notes | NoteService | `note *` | 10 `note_*` | Notes screens + editor | Zeroizing multiline editor | Vault payload | Implemented and verified; no interactive PTY session evidence |
| Projects CRUD | ProjectService | `project *` | 7 `project_*` | Projects screen | TUI projects screen | Vault payload, stable IDs | Implemented and verified (live CLI lifecycle) |
| Dynamic environments + variables | EnvironmentService | `env *`, `env variable *` | 15 `environment_*` | Project workspace, variable table | TUI env screens | Vault payload | Implemented and verified (live CLI lifecycle) |
| .env import / compare / validate | EnvironmentService dotenv | `env import`, `env compare` | `environment_import_preview`, `environment_import`, `environment_compare`, `environment_validate` | Import/compare dialogs | TUI import | Conflict strategies fail closed | Implemented but not fully verified (conflict-resolution UX paths) |
| Credential references in env vars | `resolve_authorized` (deny Never/Always-reauth; Confirm needs flag) | via `run` | via `execution_run` | Reference picker | TUI reference picker | Broken refs fail closed | Implemented and verified (denial exit 17 without `--confirm`; redacted confirmed run) |
| Secure execution | ExecutionService + ProcessRunner port | `run` (dry-run, timeout, exit codes) | `execution_run` | RunEnvironmentSheet | TUI managed-run dialog (`request_source=tui`) | Usage records | Implemented and verified on Windows via `node.exe`; Unix `/bin/sh` scenarios gated `#[cfg(unix)]` in black-box tests |
| Run configurations + working directories | RunConfigurationService, FsProjectRootResolver (machine-local mappings) | `run-config *`, `project root show/set/clear`, `run --run-config/--working-directory/--on-conflict` | `run_configuration_*`, `project_root_*`, `project_pick_directory`, `execution_preview` | RunConfigurations section, run panel preflight, settings editors | TUI run draft (`working_directory`, unpersisted) | Schema v5 additive fields; absolute roots only in machine-local store | Implemented and verified (probe scenario + Vitest + preview); preflight never authorizes (execution re-resolves); no process-directory fallback |
| Agent instructions | `agent-instructions.ts` generator over metadata only | `run` documented; broker deferred | — (clipboard/download only) | AgentInstructionsDialog (3 formats, opt-in names/cwd/run configs) | — | No values, keys, or tokens; teaches only verified CLI | Implemented and verified (generator + dialog tests; POSIX-quoted, sanitized) |
| Usage & audit | UsageService + Activity analytics | `usage list/show/stats` (`--event-type` for event rows) | 4 `usage_*` + 2 analytics commands | Runtime Activity & Execution Monitor, dashboards | TUI usage screen | Redacted records, no secret values/output | Implemented and probe/frontend verified (rows carry correlation/profile/source/run-config name/strategy/injection-count metadata); no live-process control, liveness verification, per-decision policy traces, or stdout/stderr retention |
| Dashboards / analytics | `modules/activity/analytics.rs` (gated forecast) | via usage stats | `analytics_*_dashboard` | Both dashboards | TUI dashboards | Derived from usage records | Implemented and verified; forecast honestly gated (volume/period), empty states when no data |
| Desktop application updates | Official Tauri updater plugin adapter; no custom package cryptography | n/a for update installation; CLI/desktop synchronized versions come from one Cargo package | 5 `updater_*` commands | Settings → Updates, update dialog, What's New | n/a | Non-secret local updater preferences/acknowledgement | Implemented but not fully verified: typed state/concurrency tests, Windows production-webview status smoke, workflow/packaging evidence pass; signed end-to-end update, invalid-signature/interruption matrix, and macOS/Linux runtime remain unverified |
| About/external resources | Static non-secret application metadata plus scoped official opener plugin | `kavrix --version` for CLI package version | `plugin:opener|open_url` only, exact-URL scope; no custom shell-open IPC | Settings → About, sanitized Copy System Information | n/a | No vault/user paths in copied diagnostics | Implemented and verified for Windows production-webview smoke: exact seven links enumerated, off-scope URL denied, in-scope invocation resolved; external browser completion and other platforms unverified |
| Profiles / vault admin / database | ProfileService, DatabaseService, VaultService | `db profile/vault/*` | 12 storage commands | Storage/Settings screens | via profile routing | File + MongoDB adapters | Implemented and verified after 2026-12-09 ACL fix (manifest + capabilities + permission files were missing and would deny production calls) |
| Key lifecycle / security inspection | KeyService, SecurityService | `auth *`, `key *`, `security *` | 6 `key_*` + 5 `security_*` | Security screen | TUI security screen | Key file + recovery kit | Implemented but not fully verified (share/rewrap flows need platform evidence) |
| Recovery kit | Recovery via KeyService | `auth recover`, `db recovery *` | `key_recovery_reset` | Recovery reset dialog | Pre-launch only | Recovery kit artifacts | Partially implemented (desktop reset verified by tests; full kit lifecycle partially CLI-backed) |
| Policy / grant / session / backup / transfer / agent / audit / utility | Deferred wrappers (`DeferredFeatureService`) | Routes registered, return typed `UNIMPLEMENTED` | Not exposed | Not exposed (no fake UI) | Not exposed | — | Not implemented (fail-closed, honest); 9 areas, ~57 CLI routes |
| Agent broker execution | AgentService deferred | `agent exec/run` fail closed | Not exposed | Not exposed | Not exposed | — | Not implemented; `run --agent` returns typed error, never simulated |

## IPC registration parity (2026-12-11)

- Defined custom Rust commands: 136. Registered across the two split
  `generate_handler!` routers: 136/136.
- Production frontend literal command references cover 136/136.
- `build.rs` manifest covers 136/136 and the production capability grants the
  matching 136 `kavrix:allow-*` permissions. Generated permission files are
  build artifacts; stale ignored files from historical command sets are not
  registration evidence.
- External opening is intentionally not a custom command. The only plugin
  permission is scoped `opener:allow-open-url`; production WebView2 evidence
  rejects an off-scope URL and resolves an in-scope repository URL.
- No unrestricted/generic IPC command exists; every custom command is a
  narrow, typed, deny-unknown-fields transport over a shared service or the
  official updater adapter.
