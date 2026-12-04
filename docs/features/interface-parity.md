# Interface parity

**Feature IDs:** `KAV-UI-001` through `KAV-UI-006`  
**Specification status:** target specification with evidence-bound implementation status

## Purpose and user problem

CLI, Ratatui TUI, and Tauri/React desktop must expose the same applicable capabilities and security guarantees through one shared application engine while respecting interface-specific interaction models.

## Existing implementation status

Legacy ships a CLI and Ink TUI with shared core ports but no desktop and no Ratatui. In Rust, most feature routes beyond credentials remain parser/service scaffolding that fails closed. The KAV-ONB-001 onboarding workflow is implemented end-to-end through the shared engine for two interfaces (CLI `kavrix init` guided/non-interactive stdin-frame modes; the desktop onboarding shell over typed Tauri IPC consumed by the React presentation workspace in `desktop/frontend/`, approved by ADR 0007 and integrated under ADR 0006). The credential feature family (KAV-CRED-001 through KAV-CRED-007, KAV-CRED-013) is now implemented over the shared `CredentialService` on all three interfaces: CLI routes (`add`/`get`/`ls`/`mv`/`rm` plus `credential`, `field`, `template`, hidden `vault`/`has`/`view` namespaces), a Ratatui TUI (`src/presentation/tui/`, launched by `kavrix tui` behind a TTY gate with masked unlock, reveal overlay, clipboard copy via `ClipboardPort`, and five-minute idle lock), and the desktop credentials workspace (`credential_*` typed IPC in `src/infrastructure/ipc/credential.rs` plus the React `features/credentials/` screens). Desktop evidence remains macOS-only raw-IPC probe evidence plus jsdom frontend tests; it is not visual, accessibility, packaging, or non-macOS evidence. TUI evidence is macOS terminal unit/integration coverage, not full interactive session verification. CLI/desktop/TUI equivalence has not been verified by an automated parity matrix. Credential evidence is preliminary: targeted credential tests pass (5/5 including the active-field-count bound regression) and `cargo fmt`/`check` pass after recent core fixes, but the full verification gate sweep is pending rerun — see `docs/engineering/validation-evidence.md`.

## Proposed improvements

- Define parity at workflow/service-contract level, not identical screens.
- CLI uniquely owns process exit/stdin automation.
- TUI/desktop expose guided interactions.
- Keep TypeScript constrained to `desktop/frontend/` presentation assets under ADR 0007; the Tauri integration layout is resolved by ADR 0006 and any interface expansion beyond the onboarding shell remains evidence-bound per platform.

## User journeys

Create/edit/reveal/use credential in CLI, TUI, and desktop and receive same validation/authorization/audit outcome; CLI-only automation remains documented exception.

## Business rules

- No duplicated business rules per interface.
- Security checks must not depend exclusively on interface behavior.
- Secret-bearing responses require explicit authorization in every interface.
- Feature parity means shared capabilities/security, not identical interactions.
- Non-interactive invocation must never open GUI or wait for hidden input.

## Domain entities

`ApplicationOperation`, `CliAdapter`, `TuiAction`, `DesktopCommand`, `InterfaceCapability`, `ParityMatrixRow`, `InterfaceEvidence`.

## Request and response contracts

Operation contracts in `docs/contracts/application-operations.md` are authoritative. Interface contracts map those operations to CLI routes, TUI actions, and Tauri commands. Responses use shared DTOs or interface-specific formatting of the same outcome.

## Validation rules and permissions

Validate input at service boundary regardless of interface; interface convenience validation may additionally improve UX. Rust remains authoritative for desktop. TUI presentation state is not business state.

## CLI, TUI, and desktop interactions

- **CLI** — CLI: owns process exit codes, stdin scripting, hidden compatibility routes, automation output, and exact child-process semantics.
- **TUI** — TUI: owns terminal interaction, command palette, masked input, lock timeout UX, accessibility modes, and presentation-only state.
- **Desktop** — Desktop: owns typed Tauri IPC, guided graphical workflows, accessibility, least-privilege webview integration, and explicit lifecycle/lock semantics.
## Service dependencies

Application services, CLI dispatcher, Ratatui presentation, Tauri IPC, React contracts, audit/redaction, platform lifecycle.

## Edge cases and failure scenarios

Desktop closed but vault appears unlocked, TUI cached stale state, CLI process concurrent with GUI edit, non-interactive GUI launch, webview trust-boundary bypass, hidden input prompt in CI, inconsistent authorization denial text, divergent validation.

## Compatibility considerations

Preserve pinned legacy behavior unless an explicit approved deviation/migration exists. Record command and data deviations in the migration matrices.

## Acceptance criteria

- One shared Rust service owns business behavior.
- Required positive/negative/security/concurrency/interface evidence exists before verification.
- Interface adapters share validation, authorization, transactions, cryptography, and audit outcomes.
- Feature status, contracts, matrices, and validation evidence are updated with implementation.

## Test scenarios

Use synthetic secrets and isolated/disposable infrastructure. Include malformed input, tampering, authorization denial, expiration/revocation/conflict, cancellation, bounds, redaction/plaintext-canary, migration/compatibility, and real-platform integration tests appropriate to the feature.

## Interface parity matrix

| Capability | CLI | TUI | Desktop | Notes |
| --- | --- | --- | --- | --- |
| Init/onboarding | Required | Guided equivalent | Guided equivalent | Same system service |
| Credential CRUD/search/history | Required | Required | Required | Same operation IDs |
| Folder CRUD/tree/credential moves | Implemented subset | Implemented subset | Implemented subset | `OP-FOLDER-001`–`007`/`OP-CRED-009`; TUI tree hidden below 140 columns (palette/picker fallback); evidence scope per validation-evidence.md |
| Managed tags/merge/filtering | Implemented subset | Implemented subset | Implemented subset | `OP-TAG-001`–`008`; match-any/all filtering in `OP-CRED-003` |
| Secure notes create/list/reveal/copy/edit/pin/remove | Implemented subset | Implemented subset | Implemented subset | `OP-NOTE-001`–`008`; zeroizing multiline editor complete; no interactive PTY evidence |
| Legacy organization migration | Implemented subset (CLI-only) | Not exposed | Not exposed | `OP-DATA-012`–`014` combined in `migrate preview`/`migrate apply`; deliberate CLI-only scope |
| Vault lifecycle/status | Required | Required | Required | Lock is explicit, not close |
| Entire-database destruction | Implemented hidden CLI file-backed subset | Not exposed | Not exposed | `OP-VAULT-011`; exact confirmations and validated artifact scope; MongoDB unsupported |
| Policy create/check/explain/activate | Required | Guided required | Guided required | Same evaluator |
| Grant create/inspect/revoke | Required | Required | Required | Same transaction semantics |
| Secure execution | Required | Optional launching workflow | Optional launching workflow | CLI owns exact exit/signal automation |
| Agent config/run/session inspection | Required | Inspection/guided validation | Inspection/guided validation | Broker internals remain CLI/process mode |
| Activity query/export | Required | Search/detail view | Search/detail view | Same audit query service |
| Import/export/backup/recovery | Required | Guided workflows | Guided workflows | CLI owns scripting/stdin details |
| Security inspection and owner-key lifecycle | Implemented core CLI subset including public `auth` recovery | Guided verify/rewrap/copy/share subset plus file-backed pre-launch recovery only | Guided verify/rewrap/copy/share plus typed `key_recovery_reset` dialog | Shared `KeyService`/`SecurityService`; TUI lacks in-app recovery and Mongo URI/profile override routing; desktop evidence is raw mock IPC plus jsdom, not production webview |
| Diagnostics/repair/preferences | Required | Dashboard/settings | Dashboard/settings | Same system service |
| Secret generation | Required | Required | Required | Explicit reveal/copy rules |
| Stdin frames/exit codes | Required | Not applicable | Not applicable | Interface-specific exception |
| Command palette | Optional compatibility behavior | Required | Required | Interaction parity, not business operation |

**Live evidence:** the init/onboarding row is implemented on CLI and desktop; credential CRUD/reveal/copy/templates/custom-fields and the `vault list`/`status` subset are implemented on all three interfaces per the status paragraph above. The folder/tag/secure-note rows are implemented on all three interfaces with the caveats in the Notes column; the migration row is implemented CLI-only; hidden entire-database destruction is implemented CLI-only for file-backed storage. Verification is piecewise (macOS engine integration, TUI unit/palette, jsdom frontend); CLI black-box, raw-IPC, interactive-session, cross-platform, and full-sweep evidence remain missing. Every other matrix row remains a target and fails closed (`UNIMPLEMENTED`) where scaffolded.
