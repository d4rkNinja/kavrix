# Interface parity

**Feature IDs:** `KAV-UI-001` through `KAV-UI-006`  
**Specification status:** target specification with evidence-bound implementation status

## Purpose and user problem

CLI, Ratatui TUI, and Tauri/React desktop must expose the same applicable capabilities and security guarantees through one shared application engine while respecting interface-specific interaction models.

## Existing implementation status

Legacy ships a CLI and Ink TUI with shared core ports but no desktop and no Ratatui. Rust has CLI route scaffolding only. ADR 0007 now approves a React/TypeScript presentation workspace in `desktop/frontend/`; that workspace is scaffolded with Vite, Tailwind CSS, shadcn/ui, lint/typecheck/test/build gates, and a non-privileged foundation shell. Tauri IPC integration and any operational desktop workflow remain blocked pending ADR 0006 spike evidence.

## Proposed improvements

- Define parity at workflow/service-contract level, not identical screens.
- CLI uniquely owns process exit/stdin automation.
- TUI/desktop expose guided interactions.
- Keep TypeScript constrained to `desktop/frontend/` presentation assets under ADR 0007; resolve Tauri integration layout through ADR 0006 before IPC implementation.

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
| Vault lifecycle/status | Required | Required | Required | Lock is explicit, not close |
| Policy create/check/explain/activate | Required | Guided required | Guided required | Same evaluator |
| Grant create/inspect/revoke | Required | Required | Required | Same transaction semantics |
| Secure execution | Required | Optional launching workflow | Optional launching workflow | CLI owns exact exit/signal automation |
| Agent config/run/session inspection | Required | Inspection/guided validation | Inspection/guided validation | Broker internals remain CLI/process mode |
| Activity query/export | Required | Search/detail view | Search/detail view | Same audit query service |
| Import/export/backup/recovery | Required | Guided workflows | Guided workflows | CLI owns scripting/stdin details |
| Key/session management | Required | Guided status/unlock/lock | Guided status/unlock/lock | Same keychain adapters |
| Diagnostics/repair/preferences | Required | Dashboard/settings | Dashboard/settings | Same system service |
| Secret generation | Required | Required | Required | Explicit reveal/copy rules |
| Stdin frames/exit codes | Required | Not applicable | Not applicable | Interface-specific exception |
| Command palette | Optional compatibility behavior | Required | Required | Interaction parity, not business operation |
