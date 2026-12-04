# KAV-ONB-001 remediation handoff

## 2026-12-01 final orchestrator evidence summary

The sections below are historical addenda. The current settled-tree evidence is:

- `cargo fmt --all -- --check`, `cargo check --locked --all-targets`, and `cargo clippy --locked --all-targets -- -D warnings`: passed.
- `cargo test --locked`: passed — 185 Rust unit/integration tests, 0 failed, 1 ignored live-MongoDB replica-set test; 9/9 black-box CLI tests passed.
- `cargo build --locked --release --features custom-protocol`: passed.
- module-boundary and documentation consistency checks: passed.
- frontend `npm ci`, typecheck, lint, test, and build: passed; 71/71 tests across 5 files; lint has non-failing warnings and build has a non-fatal chunk-size warning.
- `cargo audit --file Cargo.lock`: exit 0 with the allowed unmaintained-`chrono` warning; `cargo deny --locked check all`: passed with duplicate/default-feature warnings.
- final custom-protocol desktop process smoke: process alive after six seconds with zero stdout/stderr bytes under isolated repository-local HOME/XDG paths; no visual/window-count claim because accessibility automation was unavailable.
- live MongoDB was **not** rerun in the final sweep because repository-local `mongod` tooling was absent; prior loopback replica-set evidence remains historical, not final-tree proof.

The shared encrypted vault/catalog model does not persist vault descriptions. The unsupported vault-description input was therefore removed across the engine, CLI, desktop form, IPC transport, preview, and review summary rather than silently accepting and dropping user metadata.

KAV-ONB-001 remains uncommitted on `main-rust` and is **not production-ready/security-verified**. Major remaining evidence gaps are real production React visual/accessibility interaction, native picker settlement, PTY interactive CLI evidence, final-binary full desktop IPC/progress/cancellation re-probe, automated CLI/desktop equivalence matrix, Windows/Linux platform evidence, packaging/signing/notarization, and the live MongoDB operational matrix.

## Current state

Work remains uncommitted on `main-rust`. KAV-ONB-001 is substantially remediated but still **not security-verified or release-complete**.

Latest verified local gate evidence after remediation:

- `cargo fmt --all -- --check`: passed
- `cargo check --locked --all-targets`: passed
- `cargo clippy --locked --all-targets -- -D warnings`: passed
- `cargo test --locked`: passed — 145 passed, 0 failed, 1 ignored (`mongodb_initialization_end_to_end_against_replica_set`)
- module-boundary and documentation consistency checks: passed
- frontend typecheck/lint/test: passed (12/12 frontend tests)

## Completed remediation since the prior handoff

- Stage-local owner revision anchors now advance across legacy revisions 0, 1, and 2; interruption regression tests verify revision-0 and revision-1 partial states.
- Incomplete inspection no longer reports a misleading `bound` boolean. It performs secret-free structural parsing/comparison of owner key, recovery kit, container, and anchors and reports `consistent`/`inconsistent`/`unknown` per artifact. Adversarial malformed, mismatched-anchor, exposed-permission, and coherent-partial tests pass. Contract docs updated.
- Desktop cancellation state is operation-bound, rejects concurrent initialization, and cannot retarget a later operation.
- Protected-file validation rejects multi-hardlink files on Unix.
- Artifact-collision comparison is conservatively Unicode casefolded/normalized.
- Registry post-commit publication failure injection returns `ambiguous` and inspection reconciles the completed profile/artifact set.
- MongoDB non-transaction writes use majority+journal write concern; connectivity/write-concern mutation failures are conservatively classified as ambiguous. Transaction commit ambiguity remains explicit.
- A black-box CLI subprocess test initializes through protected stdin frames and scans stdout, stderr, datastore, key file, recovery kit, anchors, and registry for plaintext secret canaries.

## Still blocking release/security verification

1. MongoDB transaction/publication boundary is only partially remediated. Transaction capability is still topology/probe based, there is no server-side MongoDB partial-state inspection, and no live negative matrix for TLS, auth failure, unreachable server, standalone rejection, duplicate conflicts, transaction abort, ambiguous commit, concurrency, or full zero-knowledge scanning.
2. `onboarding_inspect_incomplete` cannot inspect MongoDB server state because the current non-secret-hint contract has no authenticated server access path. This is an explicit design conflict requiring a documented decision before implementation.
3. CLI initialization-time cancellation, real PTY evidence, automated CLI/desktop parity, crash/kill interruption recovery, full desktop production-webview visual/picker/packaging evidence, Windows behavior, and remaining secret-canary surfaces are not closed.
4. `cargo deny` license policy and full release/build/audit evidence must be rerun after any further source changes.
5. Windows/non-Unix remains unsupported/fail-closed pending native evidence.

## Important implementation notes

- Do not reintroduce a frontend/backend field named `bound` for inspection. Use the tri-state structural consistency contract.
- Occupied coherent partial artifacts are not retry-safe at the same destinations because initialization intentionally fails closed. `retrySafe` is true only for a clean target with no artifacts/profile/lock evidence.
- `unicode-normalization` is intentionally an exact dependency (`=0.1.26`) for conservative collision comparison.
- Tests must keep all temporary artifacts under `target/kavrix-test-tmp` and clean them afterward.
- No commits or pushes have been made.


## 2026-12-01 orchestrator continuation addendum

Additional completed remediation after the prior handoff snapshot:

- Desktop frontend transport validation was made substantially stricter. Response parsers now reject unexpected fields, missing fields, wrong types, oversized strings, and control-bearing strings; nested issue/strength/storage/plan/verification/artifact/picker shapes are exact. Frontend tests increased to 46/46 passing.
- Desktop recovery-step validation now sends the master passphrase in the typed secret-bearing recovery-validation request so the backend can enforce master/recovery separation at step validation time rather than deferring that rule to preview/initialization. The Tauri adapter now consumes that field and reuses the shared engine comparison rule.
- Vault-name validation was aligned with the authoritative 1-256 byte contract.
- Tauri secret/nonsecret request DTOs now use `deny_unknown_fields` for the identified request structs.
- `cargo check --locked --all-targets` passed after these edits; the Rust library suite passed 144/144 with the live MongoDB test still ignored because `KAVRIX_MONGOD` was unset. Frontend typecheck and tests passed.

Cautions:

- The rust and CLI background subagents (`4411ba7e`, `0cfd9364`) still reported as running in the orchestrator even after visible compile/test activity stopped. Inspect/collect them before further overlapping edits.
- The inspection contract now mentions optional in-memory MongoDB URIs, but `IncompleteInspectionRequest` in the shared engine still had no MongoDB URI field at the time of this addendum. This contract/implementation mismatch remains unresolved and must not be claimed complete.
- Operation-scoped progress correlation, CLI initialization-time cancellation/PTY evidence, crash/kill black-box reconciliation, MongoDB server-side inspection/live matrix, production webview visual/picker evidence, release gates, and final independent review remain open.

## 2026-12-01 desktop production-runtime evidence addendum

Desktop-scope runtime evidence was collected on macOS 27.2.1 arm64 in the Aqua GUI session using synthetic passphrases and disposable paths only. No commit or push was made.

### Real-webview dev-url IPC evidence

The debug binary was launched against a temporary localhost probe page and driven through `window.__TAURI_INTERNALS__.invoke`; the probe process was then terminated. Results:

- `onboarding_status`, defaults, all step-validation commands, clean-target inspection, completed-local inspection, MongoDB-no-URI inspection, preview with `operationId`, cancellation, and post-cancellation initialization behaved as expected.
- Progress listening was explicitly permitted: `event.listen('onboarding://progress')` succeeded, unlisten succeeded, and 15 operation-scoped events were captured with operation IDs `desktop-probe-cancel-0001` / `desktop-probe-success-0001`. Unscoped `event.emit` was correctly denied because `core:event:allow-emit` is absent.
- Cancellation evidence: cancellation was accepted in one attempt; initialization returned `CANCELLED` with the message that no datastore mutation occurred and initialization-created files were removed; cancelling again after settlement returned `CONFLICT`/`no initialization is in progress`; a subsequent initialization succeeded, proving the cancellation token did not poison later operations.
- Structural inspection evidence: a completed local artifact set reported all five artifacts `consistent`, state `none`, `retrySafe:false`, with guidance explicitly saying structural evidence does not decrypt artifacts or prove secret correctness. MongoDB without a URI reported server consistency/state `unknown`, overall `ambiguous`, `retrySafe:false`, and non-persistence guidance.
- stdout/stderr scan for the dev probe contained zero bytes and no synthetic master/recovery/MongoDB canaries.

**Blocking contract defect confirmed in the real webview:** the frontend still calls preview as `service.preview(buildInitializationRequest(...))`, whose TypeScript type `OnboardingPreviewRequest = OnboardingInitializationRequest` has no `operationId`. Rust `onboarding_preview` now deserializes the required-operation-ID `InitTransport`. A request shaped exactly as the frontend sends was rejected with `invalid args ... missing field operationId`; the same request plus `operationId` succeeded. Therefore the production UI review/preview path is currently broken unless the shared contract is fixed. This is orchestrator/shared-contract scope, not a desktop-local workaround.

### Production embedding evidence

- Plain `cargo build --locked --release` produces a **devUrl build with empty embedded assets**, even in release profile, because `tauri-build` decides dev mode from the `custom-protocol` dependency feature rather than the Cargo profile. Generated context `158f452d732bab19` had empty `phf_map!{}`, no current asset keys, and the release binary contained `localhost:1420` but zero occurrences of `index-CcbOc3BR.js`.
- `cargo build --locked --release --features custom-protocol` produced non-empty embedded assets. Generated context `1cd490b6c50c2cf0` contained `/assets/index-CcbOc3BR.js` and `/assets/index-CQb5hRmT.css`; binary hash `e7905f84813dbc67cbbaad42a14868cae2cef920e2c1c9fd14a36ab9af796aa0` contained those asset keys. A no-dev-server launch stayed alive for 5 seconds and created one onscreen 980x760 `kavrix` window with zero stdout/stderr bytes.
- Freshness was mutation-tested: `dist/index.html` was temporarily replaced with a CSP-compatible external probe page and `dist/prod-probe.js` added. Re-running the custom-protocol release build recompiled for 54.57s, changed the binary hash to `4e2575e9c41a81f87a3c95b9c1f64f98fca2fc7bf3c04868c2120c4441470536`, and the generated context/binary included `/prod-probe.js`. Thus dist changes before the Cargo build were picked up in this test. The exact ordering requirement remains: frontend build must complete before the custom-protocol Cargo build.
- The temporary embedded probe invoked real `onboarding_initialize` in the production asset context with no dev server. It created `production-container.kvx`, owner key, recovery kit, both anchors, and `profiles.json`; all files were mode `0600`, and neither stdout/stderr nor artifacts contained synthetic master/recovery canaries. This is positive production embedded-webview IPC evidence, but it used a temporary probe asset, not a visual inspection of the normal React UI.
- Dist was restored with `npm --prefix desktop/frontend run build`; `prod-probe.js` was removed and the original `index.html`/current JS hashes were restored.

### Native picker evidence

The picker command invocation produced a native modal-sized layer-8 window (880x448) in addition to the main 980x760 window and the invoke promise remained pending. A CGEvent Escape injection helper exited successfully, but after 7 seconds the picker promise still had not settled and the modal window remained. Therefore picker behavior **cannot be claimed non-interactively verified**; user selection/cancellation behavior remains unevidenced. Capabilities expose only the two picker commands and no broad filesystem permission; picker commands return only a path string or null by contract.

### Visual/accessibility honesty

No visual-design or screen-reader claim is made. Evidence is limited to window creation/geometry, existing stepper keyboard/reduced-motion/disabled-state structure, and frontend tests. A human visual/accessibility pass remains required.

### Final gates run after the runtime evidence

- `cargo fmt --all -- --check`: rc 0
- `cargo check --locked --all-targets`: rc 0
- `cargo clippy --locked --all-targets -- -D warnings`: rc 0
- `cargo test --locked`: rc 0 — 152 passed + 6 black-box passed, 0 failed, 1 ignored live-MongoDB test
- `cargo build --locked --release`: rc 0 (intentionally plain/devUrl build; final binary hash `26891f91ded1315b4c86732a1f1c62a827f716edf135f66ebef8078a1e11d3b5`)
- `python3 -B scripts/check-module-boundaries.py`: rc 0
- `python3 -B scripts/check-docs.py`: rc 0
- `npm --prefix desktop/frontend ci`: rc 0, 0 vulnerabilities; npm warned that fsevents install scripts were not approved/covered
- frontend typecheck/lint/test/build: all rc 0; tests 50/50 across 4 files; lint 19 pre-existing fast-refresh warnings and 0 errors; build chunk-size warning remains
- `cargo audit --file Cargo.lock`: rc 0
- `cargo deny --locked check all`: rc 0 (`advisories ok, bans ok, licenses ok, sources ok`) with warnings for external default features

Desktop-scope files intentionally edited by this agent in this continuation were limited to `desktop/frontend/src/features/onboarding/onboarding-flow.test.tsx` plus temporary probe scripts/artifacts under `target/kavrix-test-tmp/desktop-agent-runtime` (subsequently removed). No shared Rust service/storage/CLI/test files were edited.

## 2026-12-01 documentation reconciliation addendum

**Agent:** documentation-agent. **Scope enforced:** only `docs/**`, `desktop/frontend/README.md`, and this handoff were edited. No source, frontend source, Cargo files, rules, ADR decision content, or configuration files were modified. No commits or pushes were made. Full gates were intentionally not rerun per task instruction; the only gate run was `python3 -B scripts/check-docs.py` — **passed, exit 0**, both before and after all edits.

### What was reconciled

Prior reviews identified stale/contradictory documentation. Exact edits:

1. `desktop/frontend/README.md` — removed the stale "Tauri IPC is not integrated yet" claim; now records that typed onboarding IPC is integrated with macOS raw-IPC probe evidence, and that production React UI visual, picker settlement, packaging, accessibility, and non-macOS evidence do not exist.
2. `docs/features/interface-parity.md` — implementation status no longer says "CLI route scaffolding only" or that desktop IPC is blocked pending ADR 0006; records the two implemented onboarding interfaces and the absence of a parity matrix, plus the resolved ADR 0006 forward-reference in proposed improvements.
3. `docs/product/feature-catalog.md` — `KAV-ONB-001` evidence column no longer says "verified … desktop initialization"; now says implemented with black-box CLI, raw-IPC webview probes, live loopback MongoDB, and the latest remediation wave source-level pending final gates. `KAV-UI-003` no longer says "no Tauri IPC". `KAV-UI-005` records typed IPC/least-privilege ACL implemented for the onboarding command set. `KAV-UI-004` moved to In progress with accurate evidence text. `KAV-SYS-001` cross-references `KAV-ONB-001` as the implementing family. Registry statuses remain honest (`In progress`, never `Verified`).
4. `docs/contracts/event-contracts.md` — the onboarding progress payload contract now includes `operationId` (five exact fields), matching the implementation, the frontend exact-key validation, and `docs/contracts/onboarding.md`. This completes the previously partial fix.
5. `docs/engineering/validation-evidence.md` — added a clearly dated **2026-12-01 remediation snapshot (source-level, final gates pending)** section recording the nine primary-agent remediation items with exact source file references; the gate table, coordinated sweep, remediation-evidence list, and blocker section are now explicitly delimited as pre-remediation-wave snapshots. Desktop evidence remains described as raw-probe; no new evidence claims were added.
6. `docs/security/security-invariants.md` — introduction no longer claims no crypto/storage/recovery workflow exists; the invariant register (INV-001/002/003/004/005/009/010/011/013/015) now carries onboarding-scoped evidence statuses with explicit limits; INV-013 references the ADR 0008 narrow exception; the INV-003 and INV-015 narrative sections were updated to match.
7. `docs/migration/command-compatibility.md` — added a concrete `kavrix init` deviations section: 11 enumerated deviations (no v2 path, fixed recovery-mandatory frames, interactive `--json` semantics, no full-screen TUI, machine output shape, platform default locations vs `~/.kavrix`, no `config.toml` write, `--vault` display-name reinterpretation, MongoDB collection flag splitting, `profiles.json` vs `datastore-profiles.json`, `local` datastore spelling). Bare-invocation gap entry clarified.
8. `docs/migration/data-compatibility.md` — added the stored-data-side deviations: registry artifact filename/schema, no `config.toml` write, default artifact locations, revision-anchor filename fixture scope.
9. `docs/security/desktop-security.md` — implementation gate no longer says requirements are inactive pending ADR 0006; records current control implementation and remaining evidence gaps.
10. `docs/product/product-scope.md` — removed the stale "operational Tauri integration remains blocked until ADR 0006 validates" line.
11. `docs/contracts/onboarding.md` — validation rules now include the implemented TLS-bypass rejection and bounded pre-mutation MongoDB occupancy scan; desktop transport section records preview accepting missing `operationId`, desktop `configDir` rejection, kebab-case categories, `deny_unknown_fields`, and no-`Debug` secret transports; CLI section records the live-connectivity preflight, `--database-url-stdin` requirement, and Unix signal-cancellation boundary.
12. `docs/features/onboarding.md` — status wording now says raw-IPC webview probes rather than "verified … webview IPC probe", and records the remediation wave as source-level pending gates.
13. `docs/features/system-management.md` — cross-references `KAV-ONB-001` instead of implying onboarding is scaffold-only.
14. `docs/architecture/overview.md` — implementation-status section rewritten: deferred-services framing corrected, ADR 0006 acceptance reflected, onboarding-scope implementation listed separately from the not-implemented list, gate snapshot caveat added.
15. `docs/security/threat-model.md` — section 7 retitled "No verified cryptographic assurance" and corrected (real onboarding crypto exists but is unreviewed/unverified); asset-representation line updated.
16. `docs/security/trust-boundaries.md` — introduction and TB-5 no longer claim no secret-bearing workflow/datastore boundary exists; scoped to onboarding with honest limits.
17. `docs/product/vision.md` — "foundation only" corrected to foundation plus implemented-but-unverified onboarding.

### Source-verification evidence for the remediation record

Each of the nine remediation items was verified present in current uncommitted source (inspection only, no execution): flock adoption in `src/infrastructure/locking/mod.rs` (rustix non-blocking exclusive flock, `O_NOFOLLOW` adoption, non-Unix fail-closed); occupancy scan in `src/modules/onboarding/service.rs` + `src/modules/database/store.rs` (`inspect_contents`, `STORE_INSPECTION_SCAN_LIMIT` 2, `existing-installation` on any observed record); TLS bypass rejection in `src/infrastructure/storage/mod.rs` (`tlsInsecure`/`tlsAllowInvalidHostnames`/invalid-certificate rejection); optional transport `operationId` with preview acceptance and initialize enforcement in `src/infrastructure/ipc/tauri.rs` (plus matching frontend types); kebab-case categories in `failure_category_name` matching frontend `FAILURE_CATEGORIES`; `SecretString` typed secret fields with custom deserializers and no `Debug` on secret-bearing transports; `configDir` rejection in desktop preview/initialize; contract-order monotonic stage-entry progress emission with `completing-setup` only after publication; CLI live-connectivity preflight in `src/commands/init/service.rs`. The desktop capability file enumerates per-command permissions with event listen/unlisten only.

### Remaining documentation blockers and unresolved items

1. Full gates, runtime probes, and the MongoDB matrix must be re-established against the current tree before any evidence claim beyond the pre-wave snapshots; documentation deliberately does not claim them.
2. The root `README.md`/`CONTRIBUTING.md`/`SECURITY.md` were outside this agent's scope and were not audited for similar staleness.
3. The profile-registry artifact deviation (`profiles.json` vs legacy `datastore-profiles.json`) is recorded in both migration matrices but has no approval decision and no legacy fixture; an explicit compatibility/migration decision is required.
4. Legacy scripted MongoDB `init` frame behavior is not fully evidenced in the inventory (the legacy frame table records no `mongodb-url` frame for the container init path); the deviation list deliberately avoids claiming either way.
5. Unresolved decision register items 1–13 in `docs/adr/README.md` remain open; nothing in this reconciliation silently decides them.
6. `docs/migration/implementation-phases.md` still shows the original phase table framing ("no implementation claims" for phase 0); it was left as a forward plan rather than a status document, but a future pass should annotate current phase position.
7. The exact pre-correction progress-ordering defect could not be re-derived from the uncommitted tree (no baseline to diff); the record therefore describes verified current behavior rather than a before/after delta.

## 2026-12-01 CLI onboarding recovery addendum

**Agent:** command implementation/compatibility. **Feature:** `KAV-ONB-001`. **Scope enforced for implementation:** `src/commands/init/**`, `src/commands/frames/output.rs`, and `tests/cli_blackbox.rs`; this handoff file is the required out-of-band coordination record. No engine, Tauri, frontend, Cargo, migration-document, or compatibility-matrix source files were edited by this agent. No commit or push was made.

### CLI adapter changes made

- Interactive guided setup now treats narrowly classified user-correctable backend input failures as recoverable before initialization: validation, unsafe-destination, connection/transport, unsupported-storage, and existing-artifact input conditions. Conflict, incomplete/ambiguous internal errors, cancellation, unavailable backends, and configured installations remain fatal/fail-closed in the adapter paths where they occur.
- Destination validation now queries shared installation status for the exact non-secret draft destinations. Occupied/incomplete artifacts cannot be reused merely because the initial interactive gate let the user enter corrective navigation; the user must choose clean destinations or cancel. Non-interactive behavior remains strict: configured state always blocks, and incomplete state continues only when the service explicitly marks retry safe.
- CLI production validation now uses both shared engine recovery operations: recovery configuration validation and master/recovery independence validation. The engine error type was not changed.
- Guided navigation carries adapter-local field context to specific steps/destination fields. Because shared `OnboardingError` has no typed field component, production mapping uses operation context plus conservative inference from stable engine messages; this limitation is explicit and must not be represented as a typed engine contract.
- MongoDB URI validation failures that are URI-specific, connection/transport, or unsupported-storage user-input failures re-prompt the URI when correctable there, or return to Destinations focused on a typed destination field when appropriate.
- Recovery-destination failures return to Destinations focused on `recoveryFile`/the recovery-file prompt; collected protection-step secrets are dropped when navigating backward and must be re-entered after correction.
- Preview validation failures map back to Protection, Vault, Storage, or Destinations using adapter-local field context instead of aborting collection for correctable input errors.
- Control-bearing prompt defaults are rejected rather than rendered or silently transformed. A warning is emitted and the user must explicitly enter a replacement. Production and scripted-terminal paths share the same default-safety helper.
- Hidden `kavrix frames init` output now documents the modern database-container contract: optional leading MongoDB URL only with `--datastore mongodb --database-url-stdin`, followed by mandatory master/recovery passphrase pairs. The obsolete separate `init --legacy` frame entry was removed; no legacy mode was implemented.

### Files changed by this agent

- `src/commands/init/backend.rs`
- `src/commands/init/command.rs`
- `src/commands/init/flow.rs`
- `src/commands/init/service.rs`
- `src/commands/init/terminal.rs`
- `src/commands/frames/output.rs`
- `tests/cli_blackbox.rs`
- `.devin/agents/handoffs/task-handoff.md` (this handoff addendum only)

### Evidence commands run after the final edits

- `cargo fmt --all -- --check`: passed.
- `cargo check --locked --all-targets`: passed.
- `cargo clippy --locked --all-targets -- -D warnings`: passed.
- `cargo test --locked commands::init`: passed — 53 focused init unit tests, 0 failed.
- `cargo test --locked --test cli_blackbox`: passed — 8 black-box tests, 0 failed.
- `cargo test --locked`: passed — 175 passed, 0 failed, 1 ignored (`mongodb_initialization_end_to_end_against_replica_set`), plus 8/8 CLI black-box tests.
- `python3 -B scripts/check-module-boundaries.py`: passed.
- `python3 -B scripts/check-docs.py`: passed.

### Focused coverage added

Scripted-flow tests cover corrected unsafe data destinations, occupied/incomplete-destination correction with clean replacement input, MongoDB connection-failure URI re-entry, immediate master/recovery independence correction, unsafe recovery-destination navigation focused on recovery-file, control-bearing prompt-default rejection, and field-to-step/destination mapping. Command tests cover non-retry-safe incomplete state blocking before stdin frames are consumed. Black-box tests cover the hidden modern frames output and equal master/recovery passphrases failing before artifact creation without canary echo.

### Limitations and unresolved decisions

- No real terminal/PTY evidence is claimed. Interactive behavior evidence is scripted-terminal unit coverage only.
- No live MongoDB evidence is claimed for these CLI edits; MongoDB recovery behavior uses the seam/fake backend and existing shared validation code. The live MongoDB integration test remains ignored unless `KAVRIX_MONGOD` evidence is supplied.
- Field-specific navigation is necessarily adapter-local inference because the shared engine error contract still has no typed field. A future typed-field contract would require orchestrator approval and interface parity updates.
- Interactive continuation after an initially incomplete/non-retry-safe inspection is only a corrective-navigation opportunity. The exact destinations are rechecked in guided destination validation; same occupied/ambiguous destinations cannot proceed. This behavior still lacks real PTY evidence.
- Broader release, npm/frontend, release-binary, audit, and `cargo deny` gates were not rerun by this agent because the task requested focused CLI evidence and implementation was deliberately scoped away from those surfaces.

## 2026-12-01 engine post-mutation semantics and exact-object replacement addendum

Scoped engine remediation for KAV-ONB-001 covering post-mutation failure honesty, replacement exact-object semantics, regression coverage, and progress/occupancy placement defects. Files changed by this agent only within the assigned scope:

- `src/modules/onboarding/service.rs`
- `src/infrastructure/filesystem/mod.rs`
- `src/infrastructure/onboarding_integration_test.rs`
- `.devin/agents/handoffs/task-handoff.md` (this addendum only)

### Mutation boundary defect fixed (critical)

The post-mutation boundary previously began only after `create_database` *succeeded* (`records_mutated` was set after the call). A failure of the first mutating operation itself was therefore reconciled as pre-mutation: initialization deleted the owner key file and propagated the bare error. For MongoDB, server-side application is not atomic with the error response (write-concern timeouts and post-commit publication-validation failures mean the record may exist), so deleting the owner key orphaned the only key material for retained server-side state — a direct violation of the contract rule that ambiguity is always treated as retained protected state.

Fix: all MongoDB storage preparation (connectivity probe, transaction-capability check, store construction, occupancy scan) was hoisted out of the mutation closure into the protected-storage preparation stage, ahead of owner-key creation. The mutation closure now begins with the first mutating operation, so every failure or cancellation inside it is post-mutation by construction; the `records_mutated` flag and its misclassification are eliminated. Side effects of the hoist:

- Occupancy/scan/transport rejection now happens before any artifact creation, so rejection never depends on cleanup and never leaves debris (`mongodb_preexisting_records_block_initialization_before_mutation` passes trivially; a new scan-failure test pins the fail-closed path).
- Progress stages are now truthful: probing/scanning happen during `preparing-protected-storage` rather than inside `creating-owner-key`/`creating-encrypted-database`.
- The previously duplicated 60-line file/MongoDB mutation sequences are unified into one closure over `Box<dyn DatabaseStorePort>`; progress emission order/count is identical for both storage kinds.

### Post-mutation classification and message honesty

`post_mutation_failure` rewritten:

- Only genuine outcome-uncertainty stays `Ambiguous`: failures already classified uncertain by the storage/publication boundary (uncertain commit outcomes). Engine-level `Connection`/`Conflict` are definite at this layer because storage implementations are themselves required to map uncertain mutation commits to the ambiguous store error; the earlier blanket mapping of connection/conflict to ambiguous overstated uncertainty and is removed.
- `Authentication` keeps its security-significant category for integrity-verification failures (deliberate primary-agent decision, preserved) with post-mutation state guidance appended.
- Everything else is `Incomplete` — definite partial state.
- Messages are definite rather than hedged: artifacts **were** retained together and **nothing was deleted** (retention is deterministic on every post-mutation failure path), and every post-mutation failure directs operators to run the non-destructive incomplete setup inspection before retrying or removing any artifact.
- Registry publication failure was previously propagated bare; it is now reconciled through the same post-mutation guidance (registry-read/non-empty-registry failures become `Incomplete`; create publication failure stays `Ambiguous` because post-commit publication validation cannot prove a negative).

### Exact-object replacement semantics (protected filesystem)

`replace_owner_only_file` now carries the exact object identity (dev+ino on Unix) captured at inspection time through staging into publication. Immediately before rename the target is revalidated — still present, still owner-only single-link regular-file shape, still the same object — and fails closed otherwise ("replacement target changed/disappeared before publication"). Post-publication validation now requires the published path to be the exact staged object (same inode as the staged temp), not merely same-shaped content at the path. Documented as strongest-available-effort hardening: POSIX cannot make compare-and-replace fully atomic, and same-user adversaries remain outside the threat model. Non-Unix remains fail-closed because `inspect` never yields `ProtectedFile` there. Four new `exact_object` unit tests pin success, swapped-object rejection (foreign object content verified intact), removed-target rejection, and relinked-target rejection.

### Regression tests added

Integration (`src/infrastructure/onboarding_integration_test.rs`):

- `failure_during_database_creation_is_post_mutation_and_retains_owner_key` — the boundary-defect regression: first-mutation failure is `Incomplete`, key retained, guidance present (would have failed under the pre-fix code, which deleted the key).
- `ambiguous_store_failure_is_reported_as_uncertain_outcome` — injected `StoreError::Ambiguous` at the vault transaction stays `Ambiguous` with uncertain-outcome and inspection guidance.
- `mongodb_occupancy_scan_failure_blocks_initialization_before_mutation` — in-memory Mongo scan failure (`ConnectionRead`) fails closed before mutation: `Connection` category, no artifacts, no server-side records, no post-mutation guidance.
- `validation_rejects_control_bearing_passphrases_without_artifacts` — CR/LF/NUL in master and recovery passphrase positions reject as `Validation` before artifact creation.
- `initialization_with_mixed_case_artifact_names_succeeds` — mixed-case artifact names flow through initialization with casing preserved.
- `StoreFailurePoint` extended with `DatabaseCreation` and `AmbiguousVaultMutation` injection variants.

Filesystem (`src/infrastructure/filesystem/mod.rs`):

- `operational_canonicalization_preserves_real_component_case` — operational canonicalization preserves exact component casing while comparison canonicalization stays case-folded.
- `operational_canonicalization_resolves_symlinked_parents` (unix) — symlinked parents resolve to the real directory for correct lock/anchor derivation.
- Four `exact_object` publication tests (see above).

### Evidence commands after final edits

- `cargo fmt --all -- --check`: passed.
- `cargo check --locked --all-targets`: passed.
- `cargo clippy --locked --all-targets -- -D warnings`: passed.
- `cargo test --locked`: passed — 184 lib tests, 0 failed, 1 ignored (`mongodb_initialization_end_to_end_against_replica_set`); 9/9 black-box tests passed.
- `cargo build --locked --release`: passed.
- `python3 -B scripts/check-module-boundaries.py`: passed.
- `python3 -B scripts/check-docs.py`: passed.

### Limitations, cautions, and unresolved decisions

- No live MongoDB evidence: the replica-set integration test remains ignored without `KAVRIX_MONGOD`; the hoisted probe/occupancy ordering is exercised only through the in-memory factory.
- Pre-mutation cancellation cleanup remains best-effort (`let _ =` deletion); deletion failure can leave the owner key behind, which inspection reconciles. Unchanged pre-existing behavior.
- The `Ambiguous` post-mutation message mentions "the last write operation" generically because it covers both storage-commit and registry-publication uncertainty; the underlying store message is preserved as the message prefix.
- Unicode line terminators beyond CR/LF (NEL, VT, FF, LS, PS) and other C0/C1 controls are still accepted in passphrases: validation rejects exactly NUL/CR/LF per the implemented control rejection, and expanding rejection is a contract-visible decision outside this agent's scope.
- Vestigial `let _ = data_path;` remains in the lock-acquisition block; harmless, left to minimize churn against concurrent editors.
- Concurrent-editor caution stands: overlapping edits to `src/infrastructure/filesystem/mod.rs` were observed mid-session earlier. Re-verify file state before assuming sole authorship; the zombie background subagents noted in the prior addendum may still exist.
- Windows/non-Unix exact-object validation is fail-closed-by-construction but has no native evidence; cross-platform claims still require evidence from those platforms.

### Postscript: concurrent vault-description removal fallout (out of scope)

After this agent's verification completed, a concurrent editor removed `vault_description` from `InitializationRequest` and scrubbed it tree-wide (the field is absent from the onboarding contract, so the removal itself is contract-consistent). The edit left two pieces of fallout outside this agent's scope that currently fail `cargo clippy --locked --all-targets -- -D warnings`:

1. `src/commands/init/service.rs:95-99` — clippy `if` with identical blocks: the former "vault description" and "vault name" message-mapping branches now both yield `Some("vaultName")`; the dead branch needs removal by the CLI adapter owner.
2. `src/infrastructure/ipc/tauri.rs:208` — dead-code warning: `VaultMetadata.description` is never read after the removal.

State after the concurrent edit, re-verified by this agent: `cargo test --locked` passes — 185 lib tests, 0 failed, 1 ignored; 9/9 black-box tests. All 30 focused onboarding tests pass, including the five regression tests added above, which the concurrent edit preserved. UPDATE: the concurrent editor subsequently completed the adapter cleanup itself (both clippy fallout items resolved by 21:44 IST). Final re-verified gate state on the settled tree: `cargo fmt --all -- --check` passed, `cargo clippy --locked --all-targets -- -D warnings` passed, `cargo check --locked --all-targets` passed, `cargo test --locked` passed (185 lib + 9 black-box, 1 ignored live-Mongo), `cargo build --locked --release` passed, module-boundary and documentation consistency checks passed. The vault-description removal itself is a cross-cutting contract-adjacent decision the orchestrator should confirm was sanctioned; no contract documentation mentioned the field, but the removal threaded through engine, CLI, and Tauri layers.

## TUI agent handoff — Ratatui credential manager (in-progress tree)

### Files changed

- `src/commands/tui/command.rs` — real launch path: TTY gate (`AppError::usage`), `dialoguer::Password` masked passphrase prompt before raw mode, `CredentialService::unlock` with `config-dir`/`profile-config-dir`/`allow-insecure-transport` flags honored, `--theme`/`--ascii`/`--color`/`--no-color` parsed, best-effort `service.lock()` on every exit, `CommandOutcome::silent()`.
- `src/presentation/tui/mod.rs` — `TuiOptions` + `run()` entry returning `ExitReason::{Quit, Locked}`.
- `src/presentation/tui/app.rs` — crossterm terminal lifecycle (raw mode + alternate screen, Drop-guard restoration), event loop, 5-minute idle lock, all `CredentialService` dispatch, `app_error` CredentialError→ErrorCode mapping.
- `src/presentation/tui/state.rs` — presentation-only state, modes, dialogs, create-form, pure reducers (`select_next/prev`, `clamp_*`, `display_buffer`, `push_bounded`, `value_state_text`).
- `src/presentation/tui/screens/mod.rs` — master-detail render: toolbar, credential list, details pane with fields table (`FieldValueState` markers only), keymap bar, status line, overlays (pickers, confirm, create form, reveal view, help), degraded-terminal fallback (<56x12).
- `src/presentation/tui/components/mod.rs` — sanitized cells, ASCII/rounded border sets, centered overlays, text/confirm/picker/keymap renderers.
- `src/presentation/tui/theme/mod.rs` — legacy `ThemeId` (gold/ocean/magma/forest/violet) + concrete `Theme` palette; no-color zeroes the palette.

### Keys implemented

`j/k`/arrows, `Enter`, `Esc`, `/` search, `n` create (template picker → field form, masked sensitive inputs, Tab/BackTab navigation), `e` edit field (`update_field` Replace), `x` clear (`MaskedUpdate::Clear`), `a` add custom field (key→label→type picker→value), `r` reveal (explicit confirm for sensitive → `reveal_field(confirmed)` → RevealView overlay, `SecretString`-held, cleared on `Esc`), `c` copy (`copy_field confirmed`, confirm dialog when policy requires, 45s auto-clear), `d` duplicate (name prompt, `explicitly_authorized: true`), `D`/`Delete` remove (type-the-name confirmation + expected revision), `R` refresh, `L` lock+quit, `q` quit, `?` help.

### Evidence

- `cargo check --locked`, `cargo clippy --locked --all-targets`, `rustfmt`: zero diagnostics in owned files.
- `python3 -B scripts/check-module-boundaries.py`: passed.
- Tests added: pure-state unit tests in `state.rs` (selection clamping, masking, bounds, sanitization, reveal clear) and `TestBackend` render tests in `app.rs` (names render, `synthetic-secret-canary` canary asserted absent in normal render, present only in RevealView, gone after clear; degraded-terminal message).
- **Blocked**: `cargo test --locked --lib tui` cannot run — lib compilation fails in sibling-agent WIP files outside this scope (`src/infrastructure/ipc/credential.rs`, `src/infrastructure/ipc/tauri.rs`, `src/commands/support/credential_ops.rs`). Re-run once those land.

### Deferred / notes

- `tui` spec exposes no `--vault`/`--profile` flags; unlock uses `vault_id: None`, `profile_id: None`.
- `EnvironmentMap`/`RecoveryCodes` value entry uses `KEY=VALUE`/one-per-line text lines in dialogs.
- No splash screen (`--no-splash` accepted but N/A), no mouse capture (`--no-mouse` accepted; mouse is simply never enabled).

## Credential CLI wiring (cli agent)

**Files changed:** `src/commands/support.rs` (module decls), new `src/commands/support/credential.rs` (unlock, error mapping, JSON/text output, stdin-frame helpers, value coercion), new `src/commands/support/credential_ops.rs` (shared `run_*` leaf adapters), rewrote `command.rs` in `add/ get/ ls/ view/ rm/ has/ mv/ field/{set,list,get,remove}/ item/{create,list,show,rename,remove}/ vault/{list,status}/`, args updates (`add`, `rm`, `vault/*`, `item/create`), new folders `list/ edit/ remove/ credential/{create,list,show,edit,rename,duplicate,remove,field/{add,list,get,edit,remove}} template/{list,show,validate,create,edit,duplicate,remove}`, `src/commands/mod.rs` (23 new CommandRoute variants + catalog + dispatch), docs appendices.

**Evidence:** `cargo check --locked` — zero errors/warnings under `src/commands/**` and `src/cli/**`. `cargo fmt --all --check` clean. Full `cargo check`/`cargo test` currently blocked by unrelated in-progress files outside my ownership (`src/infrastructure/ipc/credential.rs` untracked, `src/presentation/tui/*`) which fail to compile; not touched per scope.

**Limitations:** end-to-end unlock flows untested (no composed store in unit scope); `cargo test --locked` not runnable until the unrelated files compile.

## Desktop credential management (credential IPC + React workspace) — appended

### Files changed
- `src/infrastructure/ipc/credential.rs` (new): `DesktopCredentialState`, bounded transport structs (`deny_unknown_fields`, camelCase, SecretString deserializers), `CredentialError` → stable `IpcError` category mapping, 25 `#[tauri::command]` adapters all on `spawn_blocking`, secret-free JSON serializers; unit tests for transports, masked updates, reveal serialization, error mapping.
- `src/infrastructure/ipc/tauri.rs`: `IpcError`/`internal`/secret deserializers now `pub(crate)`; new `ipc_error_named`; `run()` manages both states and registers all commands via qualified `super::credential::*` paths; `TauriDesktopLauncher::new(onboarding, credential)`.
- `src/infrastructure/ipc/mod.rs`: `pub mod credential`.
- `src/bootstrap.rs`: passes `credential.clone()` into the launcher (and `with_credential_service`).
- `build.rs`: single `DESKTOP_COMMANDS` list (13 onboarding + 25 credential/template) feeding permission generation.
- `desktop/capabilities/default.json`: `allow-*` permissions for all 25 new commands.
- `desktop/frontend/src/features/credentials/`: `contracts.ts`, `service.ts` (strict validators, `assertNoSecretResponseKeys`, `CredentialServiceError`), screens (`UnlockScreen`, `CredentialsScreen`, `CredentialTemplatesScreen`), components (`CredentialList`, `CredentialListItem`, `CredentialToolbar`, `CredentialDetailsPane`/`CredentialField`/`CredentialActions`, `CredentialEditor`, `CredentialFieldRenderer`, `TemplatePicker`, `CustomFieldBuilder`, `SensitiveValue`), `service.test.ts`, `screens.test.tsx`, `index.ts`. `App.tsx` routes onboarding → unlock → workspace with Credentials/Templates nav + Lock.

### IPC commands added
credential_unlock, credential_lock, credential_status, credential_list, credential_vaults, credential_get, credential_metadata, credential_duplicate_check, credential_create, credential_update, credential_rename, credential_remove, credential_duplicate, credential_reveal_field, credential_copy_field, credential_field_add, credential_field_update, credential_field_remove, credential_field_reorder, template_list, template_get, template_validate, template_create, template_update, template_remove.

### Evidence
- `npx tsc -b`: pass. `npm run lint` (oxlint): 0 errors, 22 warnings (react-hooks set-state-in-effect advisories). `npx vitest run src/features/credentials`: 12/12 pass.
- `cargo check --locked`: IPC/bootstrap code compiles; crate-wide check still fails on PRE-EXISTING errors in untracked `src/commands/support/credential_ops.rs` (missing `std::io::IsTerminal` import; `.map_err` on non-Result `CredentialDraftValidation`) owned by another workstream — untouched per scope.

### Deferred / limitations
- Revealed values live only in ephemeral React state; webview memory erasure is limited (rule 07).
- Environment-map editing uses a `KEY=value` textarea (`!` suffix marks secret); no per-row editor yet.
- Full release gates (clippy -D warnings, cargo test, module-boundary/docs scripts, release build) not rerun end-to-end because the concurrent `src/commands/support` breakage blocks crate-wide compilation; no visual/platform evidence.

## 2026-12-04 Feature 04/05 TUI secure-note editor handoff (heavy-task-agent, scope `src/presentation/tui/`)

### What was delivered

The primitive end-of-buffer-only TUI note editor was replaced with a full grapheme-safe multiline editor plus format toggle and safe terminal Markdown preview. Scope strictly `src/presentation/tui/`; no commits made.

**Files changed:**

- `src/presentation/tui/note_editor.rs` — NEW (~1000 lines): `NoteTextEditor` pure state machine — grapheme-safe cursor/selection/editing, soft-wrap math, viewport scroll, bounded coalesced undo/redo, paste sanitization. 20 unit tests in-module.
- `src/presentation/tui/state.rs` — `NoteEditor` refactored: embeds `NoteTextEditor`, adds `format`/`original_format` (NoteFormat), preview state, discard-armed state, manual redacted `Debug` (test-proven no content leak), constructors `for_create`/`for_edit`. `Dialog::NoteEditor` variant now boxed (clippy large-variant).
- `src/presentation/tui/app.rs` — bracketed paste enabled in `TerminalGuard` (Enable/DisableBracketedPaste), `Event::Paste` handled in run loop, full `note_editor_key` mapping, `handle_editor_paste` (sanitize + single undo unit), `finish_note_edit` persists format (`MaskedUpdate::Replace` only when changed; `CreateNoteRequest.format` on create) and **restores the editing session on save failure** (previously the buffer was destroyed on any service error). Editor construction uses the new constructors; unknown stored note format fails closed before reveal.
- `src/presentation/tui/screens/mod.rs` — `render_note_editor` rewritten: soft-wrapped rendering with per-grapheme spans, REVERSED selection highlight (incl. trailing-newline marker), real terminal cursor via `frame.set_cursor_position`, chrome shows format/dirty/mode, contextual hint line (edit/preview/discard-warning variants), `Ln X, Col Y` status. Conservative hand-rolled Markdown preview (ATX headings bold, `**bold**`, `*italic*`, inline/fenced code in accent color, list indentation, blockquotes) — no external crate, no HTML/execution/resource loading; input pre-sanitized through `sanitize_control_text` into a zeroizing copy.
- `src/presentation/tui/mod.rs` — module registration.

### tui-textarea evaluation outcome (required)

**Decision: rejected, custom editor built directly on `unicode-segmentation` 1.12.0.** Evidence from crate source (v0.7.0): `TextArea` stores `lines: Vec<String>` owned plaintext, `History` keeps `Edit` copies of edited text, and `YankText` (`Piece(String)`/`Chunk(Vec<String>)`) retains copies of every deleted/yanked fragment. All three are uncontrolled plaintext proliferation channels outside any zeroizing container; the type derives `Debug`/`Clone`. Wrapping or patching cannot retroactively zeroize those internal copies — the deciding factor is zeroization control over sensitive note content, as the mission predicted. Our `NoteTextEditor` instead keeps the document and every undo fragment in `zeroize::Zeroizing<String>`, implements no `Debug` on the editor core and a redacted manual `Debug` on `NoteEditor`, and moves/destructs through owned drop chains only.

### Key binding scheme (final)

- **Ctrl+S / Ctrl+Enter** — save (unchanged). Crossterm cannot distinguish Ctrl+Enter from plain Enter on most terminals (same CR byte); where distinguishable, both save. Ctrl+S is the reliable binding.
- **Ctrl+Z / Ctrl+Y** — undo/redo. No conflict with save/cancel; raw mode disables ISIG so Ctrl+Z is not SIGTSTP.
- **Ctrl+T** — toggle Plain/Markdown format (dirty-tracking includes format-only changes).
- **Ctrl+P** — toggle Markdown preview; in preview: ↑/↓/PgUp/PgDn scroll, no editing keys.
- **Arrows** — grapheme-wise movement; **Ctrl/Alt+←/→** — Unicode word boundaries (`unicode_word_indices`); **Home/End** — logical line; **Ctrl+Home/End** — document; **↑/↓** — visual (soft-wrapped) rows with goal column once viewport width known (render-reported), logical-line fallback before first render.
- **Shift+arrows/Home/End** — extend selection where crossterm reports SHIFT (mainstream terminals yes; some emulators/multiplexers swallow shift-modified keys — selection simply unavailable there, everything else unaffected). Typing/Backspace/Delete replaces or deletes the selection.
- **Esc** — dirty buffer: first press arms visible warning line, second press discards; any other key disarms. Clean buffer: closes immediately.

### Viewport design

Soft wrapping as primary (mission-specified): hard wrap at grapheme boundaries, width in terminal cells via ratatui `Span::width` (unicode-width semantics); wide graphemes (CJK/emoji, 2 cells) never split — row break before them when they don't fit. Very long lines remain editable through wrapping; no horizontal scroll. Vertical scroll follows cursor (`ensure_cursor_visible`, interior-mutability `Cell` so rendering stays read-only over `AppState`). Tabs render expanded (4 cells) but store as real tabs; control/zero-width graphemes render as replacement glyphs. Cursor at exact full-width row end is the documented edge case: it clamps to the row's last cell rather than a phantom continuation row.

### Paste support

`EnableBracketedPaste` in terminal guard; `Event::Paste` → sanitize (CRLF/CR→LF, strip all control chars except LF/tab) → single undo unit. Oversized paste rejected atomically with status message. Fallback documented: terminals without bracketed paste deliver paste as rapid keystrokes — consecutive char inserts coalesce into one undo unit per typing run, but embedded newlines fragment the unit (acceptable degradation).

### Undo/redo

Bounded 100 entries + 4 MiB plaintext-fragment cap (defends against 100×1 MiB worst case); consecutive char inserts coalesce into one unit (broken by movement, newline, deletion, paste); entries restore cursor and selection on undo. All fragments in `Zeroizing<String>`.

### Verification evidence

- `cargo test --locked --lib presentation::tui`: **76/76 passed** (baseline 38/38 preserved; +18 editor-core unit tests, +2 visual-movement tests, +18 app-level integration tests).
- `cargo clippy --locked --lib -- -D warnings`: **clean** (verified with real recompilation, not cache).
- `cargo clippy --locked --all-targets`: our scope clean; only foreign warning is `src/infrastructure/migration_integration_test.rs` (migration agent's scope).
- `rustfmt --edition 2024` per-file on all five touched files: clean. Did **not** run `cargo fmt --all` per instructions.
- Full `cargo test --locked --lib`: 296 passed / 1 failed — the failure is `commands::tests::catalog_contains_exactly_the_approved_executable_surface` in `src/commands/mod.rs` (**foreign scope**, parallel agent's transient catalog count 154 vs 152; file untouched by this task).

Key test names: `grapheme_left_right_never_splits_emoji_or_combining_clusters`, `insertion_and_deletion_work_mid_buffer`, `vertical_movement_preserves_goal_column`, `vertical_movement_follows_visual_rows_when_width_known`, `wrap_breaks_before_wide_grapheme_that_does_not_fit`, `scrolling_follows_cursor_after_soft_wrap`, `undo_redo_round_trips_edits`, `undo_stack_is_bounded`, `paste_is_one_undo_unit_and_control_sanitized`, `bound_rejects_oversized_edit_atomically`, `selection_survives_undo_of_replacement`, `unicode_backspace_deletes_whole_cluster`, `note_editor_dirty_escape_requires_second_explicit_press`, `note_editor_format_toggle_persists_through_state_and_marks_dirty`, `note_editor_debug_output_never_contains_content`, `paste_handler_sanitizes_and_inserts_as_one_undo_unit`, `editor_render_positions_terminal_cursor_and_renders_content`, `markdown_preview_suppresses_markers_and_renders_content`, `markdown_preview_never_emits_raw_control_sequences`, `editor_selection_renders_with_highlight`.

### Security notes

- Document + all undo fragments in `Zeroizing<String>`; drop chain: dialog close/lock/quit → `Box<NoteEditor>` drop → zeroize. No persistent clones anywhere.
- One bounded transient copy at save time (≤1 MiB) into the service-bound `SecretString` — deliberate trade-off so failed saves (revision conflict, transient error) restore the session instead of destroying user work.
- Preview sanitizes through `sanitize_control_text` into a zeroizing copy; editor surface substitutes control/zero-width graphemes with replacement glyphs — no terminal-active bytes from note content.
- Status messages contain no content. Redacted Debug test-proven.
- Residual copies (documented, unavoidable): ratatui frame buffer cells per frame, crossterm's incoming paste `String` before zeroizing-wrapping (immediate), terminal scrollback — same class as the existing reveal overlay.

### Remaining limitations / open decisions

1. **Performance**: wrap rows and word/grapheme movement are O(document) per operation; a 1 MiB note means tens of ms per up/down keypress. Fine for typical notes; a row-cache or piece-table is the future optimization if profiling demands it.
2. **Ctrl+Enter** indistinguishable from Enter on most terminals (crossterm/terminal limitation) — Ctrl+S is the primary save binding.
3. **Shift+arrow selection** depends on terminal emulator reporting; absent in some multiplexers — documented degradation, rest of editor unaffected.
4. **Preview scroll clamp** uses ratatui width semantics vs. editor hard-wrap approximation — minor row-count drift possible on zero-width clusters; clamp direction is safe.
5. **Cursor at exact full-width row end** clamps onto the last cell of the row instead of a phantom continuation row (cosmetic edge).
6. **Word-left scanning** (`unicode_word_indices().rfind`) is O(distance-to-end); acceptable at note sizes.
7. Word-level deletion (Ctrl+Backspace), copy-selection, and horizontal-scroll mode were out of scope/not required.
8. The generic bottom keymap line still shows the modal-generic hint behind the overlay; the editor carries its own contextual hint line (mission requirement satisfied there).

Foreign-scope observations (not ours to fix): `src/commands/mod.rs` catalog test count mismatch; `src/infrastructure/migration_integration_test.rs` clippy `assert_is_empty`; uncommitted parallel-agent changes in `desktop/`, `src/modules/`, `src/commands/`.

## 2026-12-04 frontend auth/onboarding UX pass (desktop/frontend only)

Scope: `desktop/frontend/**` only. Parallel backend agent owns the Rust/IPC side; `key_recovery_reset` backend implementation is assumed in flight and is NOT verified here.

### Files changed

- `src/features/security/recovery-reset.ts` (new): typed `key_recovery_reset` client — single wire-shape builder (`buildKeyRecoveryResetPayload`), strict response parser rejecting secret-shaped keys and unverified receipts, error normalization to `backend-unavailable`/`unsupported`.
- `src/features/security/components/RecoveryResetDialog.tsx` (new): two-step forgot-passphrase dialog (recovery kit file + passphrase → new passphrase + confirmation), inline validation, unavailable-backend alert, secret fields cleared on close/submit.
- `src/features/security/index.ts`: exports for the new client/dialog.
- `src/features/credentials/screens/UnlockScreen.tsx`: MongoDB URI moved behind "Advanced: remote database connection" collapsible; optional `onForgotPassphrase` link.
- `src/App.tsx`: wires `createKeyRecoveryResetClient`, `RecoveryResetDialog`, `onboardingService.pickFile` adapter for kit/key picking, `unlockNonce` remount to clear unlock secret state after recovery.
- `src/features/onboarding/components/ArtifactPathField.tsx` (new): safe-default path shown read-only with "Automatic" badge + Choose file picker; manual entry collapsed under "Advanced: enter a custom path"; auto-opens on validation issue or picker failure.
- `src/features/onboarding/components/InitializationOverlay.tsx` (new): full-screen branded progress surface driven only by backend `onboarding://progress` events; honest "waiting for first event" state; cancellation request states.
- `src/features/onboarding/components/SetupProgress.tsx`: deleted (superseded by the overlay).
- `src/features/onboarding/screens/OnboardingScreen.tsx`: renders overlay during `initialization.phase === "submitting"`, hides footer; `onCompleted` prop fires ~1.8 s after completion.
- `src/features/onboarding/steps/{Storage,Security,Recovery}Step.tsx`: artifact paths now use `ArtifactPathField`; MongoDB section restyled as a card.
- `src/features/onboarding/hooks/convenience-validation.ts`: `artifactCollisionIssues` — per-step `FORM_ARTIFACT_PATH_COLLISION` for owner-key/recovery-kit/container path reuse, attributed to the field being edited (non-authoritative; backend still authoritative).
- `src/features/onboarding/onboarding-flow.test.tsx`: `pathInput` helper opens the advanced disclosure; new collision-blocking test; initialize test updated for overlay takeover.

### Commands run / evidence

- `npm --prefix desktop/frontend run typecheck`: passed
- `npm --prefix desktop/frontend run lint`: 0 errors, 38 pre-existing warnings
- `npm --prefix desktop/frontend run test`: 184/184 passed (15 files)
- `npm --prefix desktop/frontend run build`: passed (non-fatal chunk-size warning)

### Limitations / unresolved decisions

- `key_recovery_reset` IPC contract (`request.context` + `recoveryFile`/`recoveryPassphrase`/`newPassphrase`/`newPassphraseConfirmation`, `verified: true` receipt) is frontend-assumed; must be reconciled with the backend agent's actual op name/payload. `buildKeyRecoveryResetPayload` is the single adjustment point.
- Feature IDs touched: KAV-ONB-001 (UX only — no status change claimed), KAV-KEY-007/KAV-REC-003 (frontend client only; backend recovery reset still unverified), KAV-SESS-001 (unlock screen UX only).
- `configDir` is not sent in the initialization request (pre-existing behavior); backend resolves the active installation.
- RecoveryResetDialog "Choose file" for owner-key-file reuses the onboarding picker purposes; if the backend agent prefers a dedicated picker op, only the `onPickFile` adapter in `App.tsx` needs changing.
- No Rust/docs/contract files were modified by this task.

## 2026-12-05 hidden file-backed database destruction (`OP-VAULT-011`)

Implemented hidden `kavrix destroy` as a real shared-service workflow instead of the former fail-closed vault delegate. Scope was limited intentionally to authenticated modern file-backed database containers; MongoDB destruction remains unsupported rather than partially deleting local artifacts.

### Files changed for this task

- `src/modules/vault/service.rs` / `src/modules/vault/mod.rs`: typed destroy preview/confirmation/receipt contracts; file-backed entire-database destruction; bounded artifact validation; automatic standard recovery-kit discovery; database transition + mutation locking; registry-lock cleanup; empty config-directory cleanup; partial-failure reporting; unlocked-state clearing after deletion begins.
- `src/security/protection/mod.rs` and `src/infrastructure/filesystem/mod.rs`: non-recursive `remove_empty_directory` protected-filesystem port operation; test filesystem wrappers updated.
- `src/commands/destroy/args.rs` / `command.rs`: hidden CLI adapter with truthful supported options, protected stdin frames, interactive exact-confirmation preview, JSON/text receipts, and incomplete-destruction errors.
- `src/commands/frames/output.rs`: modern destroy frame contract.
- `tests/cli_blackbox.rs`: auto-discovery and explicit-artifact lifecycle tests, missing custom artifact refusal, wrong confirmation refusal, arbitrary artifact refusal, frames contract test, cleanup and plaintext-canary assertions.
- `src/modules/key/service.rs`: small pre-existing Clippy remediation only (duplicate match arm and cohesive-function allow); no key behavior change.
- Documentation/contracts/status updated in `docs/features/vault-management.md`, `docs/features/interface-parity.md`, `docs/contracts/application-operations.md`, `docs/contracts/cli-commands.md`, `docs/migration/command-compatibility.md`, `docs/product/feature-catalog.md`, `docs/engineering/feature-traceability.md`, and `docs/engineering/validation-evidence.md`.

### Exact behavior and limits

- Confirmations are `DESTROY <databaseId>` then `DELETE REVISION <revision>`; this intentionally deviates from the legacy v2 vault/challenge contract.
- File-backed frames: `passphrase`, `DESTROY <databaseId>`, `DELETE REVISION <revision>`.
- Explicit `--artifact` values must parse as same-database owner/share key armor or recovery-kit metadata; arbitrary/foreign/malformed artifacts fail before deletion. Adjacent `.database-anchor` files are included. Standard recovery names next to the owner key are auto-discovered.
- At least one same-database recovery kit must be explicit or discoverable in this initial implementation; if a user has lost every recovery kit, destruction currently fails closed rather than deleting the remaining installation. This is a usability limitation requiring an explicit product decision/override.
- Multi-file destruction is not atomic. All scope is validated first; after deletion begins partial failure is reported truthfully and unlocked in-memory authority is cleared. No audit event exists because the audit surface is unimplemented.

### Verification

Final macOS arm64 gate evidence is recorded in `docs/engineering/validation-evidence.md`: fmt/check/clippy/test/release builds/boundary/docs/diff, frontend typecheck/lint/test/build, cargo audit, and cargo deny all passed within their stated limits. Full Rust results: 339 lib passed, 18 CLI black-box passed, 2 organization parity passed, 1 live MongoDB test ignored. Frontend: 188/188 tests passed. No cross-platform, MongoDB, PTY, fault-injection, TUI/desktop, or independent-review evidence exists for this workflow.
