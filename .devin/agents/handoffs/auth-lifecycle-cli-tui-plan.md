# Unified auth lifecycle — CLI/TUI blueprint

**Status:** implementation blueprint; planning only. No production source changed.
**Scope:** CLI command-per-folder adapters, TUI security/key flows, shared-service contract assumptions, and interface-parity semantics for owner authentication, passphrase rewrap, protected key copies/share keys, and recovery-based owner replacement.
**Evidence basis:** current working tree, including uncommitted Feature 10/11 key/security work. Line references below are approximate and must be rechecked before editing.

## 1. Executive summary

Kavrix already has a real owner-key lifecycle service and a hidden CLI key surface, plus a TUI `View::Security` state machine that calls the same `KeyService`. The missing unified piece is **recovery-based owner replacement** (`OP-KEY-008` / `OP-REC-005`) and a coherent user-facing `auth` surface. Recovery CLI routes are currently placeholder delegates that always fail closed; TUI has no recovery flow; desktop has key IPC but no forgot-password/recovery unlock path.

Recommended first slice:

1. Keep `KeyService` as the single owner of owner-key lifecycle, including a new typed `replace_owner_from_recovery` operation.
2. Add a small public `auth` CLI namespace for everyday lifecycle operations, while preserving hidden `key`, `recovery`, `db key`, and `db recovery` compatibility routes.
3. Extend the existing TUI security `KeyFlow` machinery with a recovery flow and optional MongoDB URI secret step so TUI reaches the same service contract as CLI/Desktop.
4. Do not implement recovery-kit management (`OP-REC-001`–`004`, `006`) in this slice unless a separate typed `RecoveryService` contract and service-registry accessor are approved; those routes must remain honestly fail-closed rather than wired to guessed semantics.

## 2. Current-state findings

### 2.1 CLI architecture

- `src/cli/parser.rs` resolves canonical leaf paths and builds `CommandInvocation`.
- `src/commands/mod.rs` owns:
  - `mod` declarations for every command folder;
  - `root_command()` clap tree;
  - `CommandRoute` enum;
  - `EXECUTABLE_ROUTE_CATALOG` (`&[&str]` paths);
  - `CommandRoute::resolve`;
  - `execute_route` dispatch;
  - catalog/folder consistency tests (`EXECUTABLE_ROUTE_CATALOG.len() == 162` at present).
- Every executable leaf has `src/commands/<route>/args.rs`, `command.rs`, `mod.rs`.
- `src/commands/support.rs` provides `CommandSpec`, `build_command`, option templates, `delegate`, and shared command-shape helpers.
- Implemented handlers are thin adapters. They collect non-secret args and protected stdin/masked secrets, call typed services, and map typed errors to `AppError`/`CommandOutcome`.

### 2.2 Existing implemented key CLI

Hidden `key` group in `src/commands/key/mod.rs` has:

| Route | Adapter | Shared service |
|---|---|---|
| `key status` | `src/commands/key/status/command.rs` → `support::key_ops::status` | `KeyService::status` |
| `key verify` | `key/verify` → `key_ops::verify` | `KeyService::verify` |
| `key change-passphrase` | `key/change-passphrase` → `key_ops::change_passphrase` | `KeyService::change_passphrase` |
| `key rewrap` | `key/rewrap` → same change-passphrase adapter | compatibility alias |
| `key copy` | `key/copy` → `key_ops::copy` | `KeyService::copy_protected_key` |
| `key share` | `key/share` → `key_ops::create_share` | `KeyService::create_share_key` |

`src/commands/support/key_ops.rs` already provides:

- `KeyContextRequest` construction from `--profile`, `--config-dir`/`--profile-config-dir`, `--key-file`, `--allow-insecure-transport`, and optional Mongo URI.
- `requires_mongo_uri` probing before reading secrets.
- Interactive masked prompts through `dialoguer::Password`.
- Protected stdin frames through `init::frames::read_secret_frames`.
- JSON/text output mapping with sanitized paths/IDs.
- `key_error` mapping from `KeyErrorCategory` to stable `ErrorCode`s.

Important frame-order fact: `read_inputs_for_service` consumes the MongoDB URI frame **first** when required/requested, then the labeled secret frames. Existing `frames/output.rs` entries for `key copy`, `key rewrap`, and `key change-passphrase` omit the optional `[mongodb-url,]` prefix even though the adapter supports it; that documentation should be corrected in the same change.

### 2.3 Recovery CLI is placeholder-only and currently incompatible with typed adapters

- `src/modules/recovery/service.rs` is a `DeferredFeatureService` wrapper; every call returns typed `UNIMPLEMENTED` exit 1.
- All of these handlers ignore `ArgMatches` and call `support::delegate(FeatureArea::Recovery, ...)`:
  - `src/commands/recovery/{create,verify,revoke,status,use}/command.rs` (hidden legacy group)
  - `src/commands/db/recovery/{create,verify,status,revoke,use}/command.rs` (visible modern `db` group)
- `support::delegate` passes only `CommandInvocation`, not parsed arguments, so these commands cannot become functional without being rewritten as typed adapters like `key_ops`.
- Recovery arg shapes are legacy-shaped and inconsistent:
  - hidden `recovery` uses `--key-file`, `--vault`, legacy database options, `--recovery-passphrase-stdin`, `--new-passphrase-stdin`, `--output-key-file`/`--destination`, positional `slotId`;
  - `db recovery` uses modern `DatabaseOwnerRouting`/`DatabaseSecrets` templates but handlers ignore every value;
  - `frames/output.rs` documents frame contracts that are not executable;
  - `db recovery use` intentionally omits `--key-file` while hidden `recovery use` includes it.
- `src/modules/recovery/kit.rs` has strict recovery-kit parse/open helpers and onboarding uses kit creation, but there is no typed recovery service API yet.
- `docs/contracts/application-operations.md` lists `OP-REC-001`–`006`; `docs/contracts/key-management.md` explicitly defers `OP-KEY-008`.

### 2.4 `KeyService` API surface

Current public(crate) methods in `src/modules/key/service.rs`:

```rust
KeyService::status(&KeyContextRequest) -> Result<KeyStatus, KeyError>
KeyService::verify(&KeyContextRequest, &SecretString) -> Result<KeyVerification, KeyError>
KeyService::change_passphrase(&KeyContextRequest, current, new, confirmation)
    -> Result<KeyOperationReceipt, KeyError>
KeyService::copy_protected_key(&KeyContextRequest, current, destination, new, confirmation, overwrite)
    -> Result<KeyOperationReceipt, KeyError>
KeyService::create_share_key(&KeyContextRequest, current, destination, share, confirmation)
    -> Result<KeyOperationReceipt, KeyError>
KeyService::requires_mongo_uri(&KeyContextRequest) -> Result<bool, KeyError>
```

`KeyContextRequest` fields are `profile_id`, `config_dir`, `key_file_override`, `mongo_uri`, and `allow_insecure_transport`.

There is **no** recovery/owner-replacement method today.

### 2.5 TUI current state

- `src/commands/tui/command.rs` requires TTY stdin/stdout, prompts once for the vault passphrase, calls `CredentialService::unlock`, then constructs `OrgServices` with `FolderService`, `TagService`, `NoteService`, `KeyService`, `SecurityService`, and a non-secret `KeyContext`.
- `src/presentation/tui/state.rs` defines `View::{Credentials,Notes,Security}`, `TuiAction`, `PALETTE_ENTRIES`, `KeyFlowKind`, `KeyFlowStep`, `KeyFlowSecrets`, `KeyFlow`, and `SecurityUiState`.
- `src/presentation/tui/app.rs` implements:
  - `security_action_for_key` and `View::Security` gating through `action_available`;
  - masked `key_flow_prompt`, `start_key_flow`, `advance_key_flow`, `submit_key_flow_text`, `finish_key_flow_input`, `execute_key_flow`, and `confirm_key_flow`;
  - service calls to `KeyService::{verify,change_passphrase,copy_protected_key,create_share_key}` and `SecurityService::verify_integrity`;
  - receipt display in `SecurityUiState.operation_receipt`.
- Current TUI `KeyContext` has **no `mongo_uri`** and `commands/tui` supplies `profile_id: None`, `key_file_override: None`; interface-parity docs already record that TUI lacks Mongo URI/profile override routing.
- `src/presentation/tui/screens/mod.rs` renders security status, inspections, verification receipts, operation receipts, and footer guidance.

### 2.6 Desktop current state and “forgot password” parity

- Desktop IPC already has typed key commands in `src/infrastructure/ipc/key.rs`: `key_status`, `key_verify`, `key_change_passphrase`, `key_copy_protected`, `key_create_share`.
- `src/infrastructure/ipc/security.rs` has `KeyContextTransport` (camelCase, `deny_unknown_fields`, bounded paths/profile IDs, zeroizing passphrase/Mongo URI fields) and maps `KeyErrorCategory` to named IPC errors.
- Desktop mutating key commands use explicit confirmation booleans (`confirmRewrap`, `confirmSameAuthority`, `confirmOverwrite`, `confirmWholeDatabaseAccess`) and `spawn_blocking` for Argon2id work.
- `desktop/frontend/src/features/credentials/screens/UnlockScreen.tsx` only collects master passphrase + optional MongoDB URI and calls `credential_unlock`; there is **no forgot-password or recovery-kit unlock flow**.
- Onboarding has a `RecoveryStep` for creating/storing the recovery kit, but that is initialization-time material creation, not owner replacement.

**Parity semantics:** do not call this “forgot password.” The product model is independent recovery-kit owner replacement. CLI/TUI should expose an explicit, confirmed `auth recover`/`Recover owner access` workflow; desktop parity requires a future typed IPC command plus an intentional “Use a recovery kit” path, not a silent reset. Until that IPC exists, docs must mark desktop owner recovery as missing/deferred.

## 3. Recommended shared-service contract

Implement recovery owner replacement once, in the shared service layer, before interface work.

### 3.1 Ownership recommendation

Use `KeyService` for `OP-KEY-008` because it already owns:

- profile/registry resolution;
- protected key-file reads/writes;
- database/store opening and Mongo URI handling;
- owner-slot/database-root verification;
- revision-anchor verification/publication;
- secret-free receipts and `KeyErrorCategory` mapping.

`OP-KEY-008` and `OP-REC-005` should be documented as the same underlying owner-replacement operation unless the contract review decides they are distinct steps. Do not create a second business implementation in `RecoveryService` or adapters.

### 3.2 Assumed additive API

```rust
pub(crate) struct OwnerRecoveryRequest {
    pub recovery_file: String,
    pub output_key_file: String,
    // overwrite policy is a contract decision; prefer create-only for the
    // simplified auth route unless legacy compatibility requires otherwise.
}

pub(crate) fn replace_owner_from_recovery(
    &self,
    context: &KeyContextRequest,
    recovery: &OwnerRecoveryRequest,
    recovery_passphrase: &SecretString,
    new_owner_passphrase: &SecretString,
    new_owner_passphrase_confirmation: &SecretString,
) -> Result<OwnerRecoveryReceipt, KeyError>
```

The service contract must define, at minimum:

- whether the old owner key file/profile is replaced in place, a fresh output key is written and the profile is updated, or both paths are supported;
- whether `--output-key-file`/`--destination` are aliases and their precedence;
- whether a separate `--anchor-file` is required or the anchor is derived beside the output key;
- expected database revision/slot transition, final recovery-slot rules, and audit event requirements;
- whether previous owner access is revoked, remains valid through copied keys, or follows legacy slot semantics;
- conflict behavior for existing output/anchor/profile artifacts;
- cancellation/interruption rollback guarantees.

The receipt should be secret-free and include enough public metadata for CLI/TUI/Desktop parity: profile/database/key-slot identifiers, output key path, format version, verified flag, semantics string, database revision, recovery slot ID, previous/new owner slot IDs where applicable, and anchor verification state. Reusing `KeyOperationReceipt` is acceptable only if it is extended additively; otherwise introduce `OwnerRecoveryReceipt`.

## 4. Proposed CLI surface

Add a public `auth` group as a **simplified addition** that delegates to the same operations as hidden compatibility routes.

### 4.1 Routes

| Route | Operation | Service call | Secret input |
|---|---|---|---|
| `kavrix auth status` | `OP-KEY-002` | `KeyService::status` | none |
| `kavrix auth verify` | `OP-KEY-001` | `KeyService::verify` | `[mongodb-url,] passphrase` |
| `kavrix auth change-passphrase` | `OP-KEY-005` | `KeyService::change_passphrase` | `[mongodb-url,] current,new,new-confirm` |
| `kavrix auth recover` | `OP-KEY-008` / `OP-REC-005` | `KeyService::replace_owner_from_recovery` | `[mongodb-url,] recovery-passphrase,new-owner,new-owner-confirm` |

Do **not** add `auth unlock`/`auth login`: CLI commands are invocation-scoped and already authenticate per operation. Persistent unlock belongs to TUI/Desktop/session work.

Do **not** add `auth copy` or `auth share` in this slice. They are key-management/share-bootstrap operations, not authentication lifecycle, and already have hidden `key copy`/`key share` and `db key create` routes. If product later wants them under `auth`, document them as simplified aliases to the same operations.

### 4.2 Argument shapes

Use dedicated folders per `AGENTS.md`/Rule 05.

- `auth status`
  - templates/options: profile/config selection, optional `--key-file` override, `--json`;
  - no secret-input flags.
- `auth verify`
  - profile/config/key-file routing;
  - `--profile`, `--allow-insecure-transport`, `--database-url-stdin`, `--passphrase-stdin`, `--json`;
  - no passphrase argv/environment input.
- `auth change-passphrase`
  - same routing as `auth verify`;
  - replacement passphrase only through stdin/masked prompt.
- `auth recover`
  - same routing as `auth verify`;
  - required `--recovery-file <path>`;
  - required `--output-key-file <path>` for the simplified route;
  - no `--destination` alias and no `--overwrite` unless the service contract explicitly supports it; prefer create-only protected destination;
  - `--anchor-file` only if the approved contract requires a separate anchor destination.

Add a narrow `OptionTemplate::AuthKey` in `src/commands/support.rs` if needed rather than reusing `KeyOnly`, because `KeyOnly` currently exposes an unused `--source` option. Do not silently accept and ignore `--source`.

### 4.3 Prompt/frame/JSON behavior

- Interactive mode: masked `dialoguer::Password` prompts in the same order as stdin frames after any non-secret path arguments.
- Non-interactive mode: require protected stdin flags; never read secrets from argv/env.
- MongoDB URI is a protected secret frame/prompt, not a normal option value.
- `auth status` emits no prompts/frames.
- `auth recover` must not ask for the lost/current owner passphrase.
- JSON output must contain only sanitized public IDs, paths, booleans, revisions, counts, warnings, and semantics. Never include passphrases, recovery keys, portable keys, Mongo URIs, decrypted values, or control-bearing strings.
- Human output must state recovery semantics plainly: owner replacement from recovery, not passphrase rewrap and not root-key rotation; previous owner key behavior must match the service contract.

### 4.4 `frames/output.rs`

Add entries:

- `auth status` — `(none; reads no secrets)`
- `auth verify` — `[mongodb-url,] passphrase`
- `auth change-passphrase` — `[mongodb-url,] current-passphrase, new-passphrase, new-passphrase-confirm`
- `auth recover` — `[mongodb-url,] recovery-passphrase, new-owner-passphrase, new-owner-passphrase-confirm`

Also correct existing `key copy`, `key rewrap`, `key change-passphrase`, and `key share` entries to include the optional leading MongoDB frame where the adapter supports it.

## 5. CLI files to modify/create

Create:

```text
src/commands/auth/mod.rs
src/commands/auth/status/{mod.rs,args.rs,command.rs}
src/commands/auth/verify/{mod.rs,args.rs,command.rs}
src/commands/auth/change-passphrase/{mod.rs,args.rs,command.rs}
src/commands/auth/recover/{mod.rs,args.rs,command.rs}
src/commands/support/auth_ops.rs
```

Modify:

```text
src/commands/mod.rs                 # mod auth; group; CommandRoute variants; catalog; execute_route; count test
src/commands/support.rs             # declare auth_ops; optionally add OptionTemplate::AuthKey
src/commands/frames/output.rs       # auth contracts + key Mongo-frame documentation fix
src/commands/support/key_ops.rs     # only if shared helper extraction is needed; avoid behavior drift
```

`auth_ops.rs` should contain only adapter logic: argument extraction, protected input collection, service invocation, output mapping, and error mapping. For status/verify/change-passphrase it may call existing `key_ops` helpers or thin wrappers around the same `KeyService` methods; it must not duplicate service logic.

`auth recover` must not be registered as functional until `KeyService::replace_owner_from_recovery` exists and is tested. If the route is added earlier for parser stability, its handler must fail closed with `UNIMPLEMENTED` rather than pretend success.

## 6. Recovery compatibility-route disposition

Keep existing `recovery` and `db recovery` routes fail-closed in this slice. Do not wire them to `KeyService::replace_owner_from_recovery` by guessing legacy semantics.

Future work required before those routes can be implemented:

- Define typed `RecoveryService` methods or an approved equivalent for `OP-REC-001`–`006`.
- Add a typed service-registry accessor if `RecoveryService` is composed separately.
- Rewrite every recovery `command.rs` to parse `ArgMatches` and call typed service methods; `support::delegate` cannot carry command arguments.
- Resolve `--output-key-file` vs `--destination`, `--anchor-file`, profile/key-file update behavior, final-slot protection, audit requirements, and visible-vs-hidden `db recovery` status.

## 7. TUI blueprint

### 7.1 Reuse existing machinery

Extend, do not replace:

- `View::Security` and `SecurityUiState`;
- `KeyFlowKind`, `KeyFlowStep`, `KeyFlowSecrets`, `KeyFlow`;
- `key_flow_prompt`, `start_key_flow`, `advance_key_flow`, `submit_key_flow_text`, `finish_key_flow_input`, `execute_key_flow`, `confirm_key_flow`;
- `TuiAction`, `PALETTE_ENTRIES`, `security_action_for_key`, `action_available`;
- security screen receipt rendering in `screens/mod.rs`.

### 7.2 New action and flow

Add:

```rust
TuiAction::RecoverOwnerAccess
```

Suggested security-view key: `o` (unused today) or `u`; update palette, help/tests accordingly.

Extend flow state with dedicated variants rather than overloading `CurrentPassphrase`:

```rust
KeyFlowKind::RecoverOwnerAccess

KeyFlowStep::RecoveryKitPath        // non-secret source path
KeyFlowStep::OutputKeyPath          // non-secret destination path
KeyFlowStep::MongoUri               // masked, only when required
KeyFlowStep::RecoveryPassphrase     // masked
KeyFlowStep::NewOwnerPassphrase     // masked
KeyFlowStep::ConfirmOwnerPassphrase // masked
```

Add matching `TextAction` variants and zeroizing secret fields for recovery passphrase, new owner passphrase, confirmation, and optional Mongo URI. Add a second non-secret path field to `KeyFlow` (for example `source_path`) because recovery needs both kit source and output key destination.

`KeyFlowStep::next` should encode the recovery sequence explicitly. `key_flow_prompt` must mask every secret/Mongo URI prompt and leave only paths unmasked.

### 7.3 MongoDB parity gap

Current TUI `KeyContext` cannot carry `mongo_uri`; Mongo-backed key operations fail or are unreachable. For unified auth parity:

- Before starting any key/security flow, call `KeyService::requires_mongo_uri` with the non-secret `KeyContextRequest`.
- If true, insert `KeyFlowStep::MongoUri` before secret prompts for `VerifyKeyFile`, `VerifyIntegrity`, `ChangePassphrase`, `CopyProtectedKey`, `CreateShareKey`, and `RecoverOwnerAccess`.
- Store the URI only in zeroizing flow state; convert to `SecretString` only when building `KeyContextRequest` for the service call.
- Never render, persist, log, or include it in status/receipt JSON.
- If `requires_mongo_uri` fails, show a safe status error and do not open the flow.

This fixes the existing TUI Mongo parity gap for all key flows, not only recovery.

### 7.4 Confirmation and execution

- `RecoverOwnerAccess` is mutating and must pass explicit confirmation.
- Add `ConfirmAction::ConfirmOwnerRecovery` and include it in `is_key_flow_confirm_action`.
- Confirmation copy must state:
  - recovery kit will replace owner access;
  - this is explicit/audited owner replacement, not passphrase rewrap;
  - previous owner-key behavior follows the service contract;
  - recovery cannot revoke already copied ciphertext.
- `confirm_key_flow` must map `ConfirmOwnerRecovery` only to `KeyFlowKind::RecoverOwnerAccess`.
- `execute_key_flow` calls `org.keys.replace_owner_from_recovery`, then `refresh_security` and stores only the secret-free receipt.
- Esc/cancel must drop all zeroizing buffers; no dialog buffer may survive cancellation.
- Update `screens/mod.rs` footer/help text to mention owner recovery once implemented.

### 7.5 TUI files

Modify:

```text
src/presentation/tui/state.rs       # actions, palette, flow kinds/steps/secrets, availability
src/presentation/tui/app.rs         # key mapping, dispatch, prompts, Mongo URI handling, execution, confirmation, tests
src/presentation/tui/screens/mod.rs # security footer/help text
src/commands/tui/command.rs         # likely unchanged unless routing/profile options change
```

No new TUI screen is required for the first slice; reuse `View::Security` and modal flows.

## 8. Error mapping

### CLI

Reuse `key_ops::key_error` for `KeyError` categories:

| `KeyErrorCategory` | `ErrorCode` | Exit |
|---|---:|---:|
| `Validation` | `UsageError` | 2 |
| `Missing` | `CredentialMissing` | 11 |
| `Conflict` | `RevisionConflict` | 19 |
| `Authentication` | `AuthenticationFailed` | 10 |
| `Binding` / `Integrity` / `Unsafe` | `SecurityIntegrityFailure` | 16 |
| `Storage` | `DatastoreFailure` | 15 |
| `Unsupported` | `UsageError` | 2 |
| `Internal` | `UnclassifiedFailure` | 1 |

Review note: `Conflict` currently maps to `REVISION_CONFLICT`, which may be wrong for protected-destination/profile/key-slot conflicts in owner replacement. Do not silently change shared mapping; get a contract decision for recovery conflict classes.

### TUI

Surface typed service errors as safe status-line text only. No process exit contract; never render secret material or raw internals beyond the service’s operator-safe message.

### Desktop parity reference

`src/infrastructure/ipc/security.rs::key_error` maps categories to named IPC errors (`validation`, `not-found`, `conflict`, `authentication`, `binding`, `integrity`, `unsafe`, `storage`, `unsupported`, `internal`) and uses `confirmation-required` for missing consent flags. A future owner-recovery IPC command should reuse this mapping and require an explicit owner-replacement confirmation boolean.

## 9. Test plan

### CLI

Add/extend black-box coverage:

- `auth status` succeeds on initialized file-backed vault and emits no secrets.
- `auth verify` succeeds with correct protected frame; wrong passphrase → `AUTHENTICATION_FAILED`.
- `auth change-passphrase` preserves database/key-slot identity and reports non-rotation semantics.
- `auth recover` blocked until service exists; once implemented cover:
  - correct kit + independent new owner passphrase succeeds;
  - wrong recovery passphrase fails without partial mutation;
  - kit bound to another database/slot fails closed;
  - output path collision fails unless overwrite is explicitly supported;
  - old/new owner access semantics match contract;
  - no passphrase/key canaries in stdout/stderr/files.
- Missing stdin flags → `USAGE_ERROR` without prompts.
- `--json` emits one JSON document/envelope, no ANSI.
- Route catalog/folder tests updated for four new leaves.

### TUI

Extend unit tests in `state.rs`/`app.rs`:

- security keybinding and palette reachability for `RecoverOwnerAccess`;
- action availability limited to `View::Security`;
- masked prompts for recovery passphrase/new owner/confirmation/Mongo URI;
- full `KeyFlowStep::next` sequence and cancellation zeroization;
- mismatched confirmation cannot execute;
- service called once and only secret-free receipt stored;
- Mongo URI step inserted only when `requires_mongo_uri` is true.

### Service/security prerequisites

Before enabling recovery UI, shared service needs evidence for:

- kit format/binding/tamper/wrong passphrase;
- database/slot mismatch and revoked/final-slot rules;
- atomic database/key-file publication and interruption rollback;
- old/new owner access and anchor verification;
- concurrency with unlock/share bootstrap;
- audit event if required;
- no plaintext canaries across files/logs/JSON/IPC/TUI state.

## 10. Documentation updates required with implementation

- `docs/contracts/key-management.md`: add `OP-KEY-008` request/response/error/semantics.
- `docs/contracts/application-operations.md`: clarify `OP-KEY-008` vs `OP-REC-005` alias/ownership.
- `docs/contracts/cli-commands.md` and `docs/contracts/desktop-commands.md`: record `auth` routes and future desktop recovery command.
- `docs/migration/command-compatibility.md`: record `auth` as simplified additions; record deviations from hidden `key`/`recovery` routes.
- `docs/features/key-management.md`, `docs/features/recovery-management.md`, `docs/features/interface-parity.md`, `docs/migration/feature-parity.md`, `docs/engineering/feature-traceability.md`, and validation evidence must distinguish implemented/deferred/verified.

## 11. Ordered implementation plan

1. **Service contract first:** define and implement `KeyService::replace_owner_from_recovery` (or approved owning-service equivalent) with typed request/receipt/errors and service tests.
2. **CLI `auth` status/verify/change-passphrase:** add folders/routes/catalog entries and thin adapters reusing `KeyService`/`key_ops`; update frames docs and route-count test.
3. **CLI `auth recover`:** add only after step 1; wire `auth_ops::recover` and protected frames.
4. **TUI Mongo URI support:** extend `KeyFlow`/`KeyContextRequest` construction so all existing key/security flows can serve Mongo-backed profiles.
5. **TUI recovery flow:** add `RecoverOwnerAccess`, palette/keybinding, dedicated steps, confirmation, execution, and tests.
6. **Recovery compatibility routes:** leave fail-closed until `RecoveryService` contract/registry/accessor and legacy semantics are approved.
7. **Desktop parity follow-up:** add typed `key_replace_owner_from_recovery`/`recovery_use` IPC and unlock/security UI path in a separate desktop-scoped task; update parity docs to remove the deferred marker only with evidence.

## 12. Files changed by this planning task

- `.devin/agents/handoffs/auth-lifecycle-cli-tui-plan.md` — this blueprint only.

No production source, tests, docs, or desktop files were modified.

## 13. Commands run / evidence

Read-only inspection only; representative commands/tools used:

- `git status --short` and `find src/commands ...` to confirm working-tree command layout.
- File reads/greps across `src/commands`, `src/modules/key`, `src/modules/recovery`, `src/presentation/tui`, `src/infrastructure/ipc`, `desktop/frontend/src`, `docs/`, `rules/`, and `.devin/agents/`.

No build/test gates were run because this task produced no code changes.

## 14. Limitations and unresolved decisions

- Exact owner-replacement semantics are not yet contracted: in-place profile replacement vs fresh output key/profile update, anchor destination, overwrite policy, old-key revocation, and audit requirements need service-contract approval.
- `--output-key-file` vs `--destination` precedence remains an open legacy decision (`docs/adr/README.md` item 9).
- Recovery-kit management operations are intentionally out of scope until a typed `RecoveryService` and registry accessor exist.
- TUI Mongo URI support expands existing key flows beyond the minimal recovery path; it is recommended for parity but increases test surface.
- Desktop has no forgot-password/recovery unlock flow today; CLI/TUI work must not claim desktop parity for owner replacement until typed IPC and frontend evidence exist.
- `KeyErrorCategory::Conflict → REVISION_CONFLICT` may be semantically wrong for file/profile conflicts; needs contract review rather than silent remapping.
