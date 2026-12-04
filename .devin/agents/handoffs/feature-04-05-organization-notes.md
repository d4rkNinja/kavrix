# Feature 04/05 organization and secure-notes handoff

## Current implementation truth

Work is uncommitted in the user's current branch and mixed with extensive prior unrelated work. Do not revert unrelated files.

Implemented and compiling:

- Shared encrypted organization model inside the structured vault payload:
  - `src/modules/credential/organization.rs`
  - `src/modules/credential/folders/mod.rs`
  - `src/modules/credential/tags/mod.rs`
  - `src/modules/note/mod.rs`
  - additive organization fields in `src/modules/credential/legacy.rs`, domain projections, and `CredentialService`.
- Folder service: create/get/list/tree/update/move/remove plus atomic credential moves; maximum depth 5; cycle/self-parent/cross-vault/sibling-duplicate validation; recursive deletion is archived/tombstone behavior rather than plaintext hard deletion.
- Tag service: create/get/list/update/assign/unassign/merge/remove; normalization, usage counts, match-any/all credential filtering, note associations.
- Unified note service: standalone and credential-attached notes, plain/Markdown formats, sensitive default, pin, revisioned updates, explicit reveal confirmation, sensitivity-downgrade confirmation, bounded 1 MiB content, credential deletion archives attached notes. `copy_content` now routes through the shared clipboard port helper on `CredentialService`.
- CLI adapters in `src/commands/support/organization_ops.rs` and dedicated route folders under `src/commands/folder/`, `src/commands/tag/`, and `src/commands/note/`; credential listing/create was extended for organization filters/folder assignment.
- Engine integration coverage exists as three broad tests in `src/infrastructure/credential_integration_test.rs`: folder hierarchy/move/filter/removal, managed tags, secure notes.
- Desktop IPC module `src/infrastructure/ipc/organization.rs` is registered in `src/infrastructure/ipc/tauri.rs`, `build.rs`, and `desktop/capabilities/default.json`. Credential IPC list/create/detail/summary contracts now carry organization filters/identity fields.
- Desktop React organization sidebar and secure-notes screen exist:
  - `desktop/frontend/src/features/organization/`
  - `desktop/frontend/src/features/notes/`
  - credential rows are drag sources; sidebar folder rows are drop targets; keyboard/menu alternative is “Move”.
  - secure notes are a top-level app view; attached notes section is embedded in credential details.
  - Markdown preview is safe-by-construction React rendering without `dangerouslySetInnerHTML` or external resource loading.

## Important fixes made in this continuation

- `note_list_for_credential` IPC request shape was corrected to a single typed request containing `vaultId` and `credential`; the previous two-argument shape did not match the frontend wrapper.
- Clipboard copying for notes does not duplicate clipboard policy logic; `CredentialService::copy_secret_text_best_effort` performs composed-port validation/copying after the note service has authorized disclosure.
- A real TUI palette bug was fixed: palette action availability is now evaluated against the palette origin mode while the palette state is owned by dispatch. Tests were repaired where they encoded stale assumptions (first field type sensitivity, clipboard unsupported check ordering, custom-field selection).

## Verification evidence in this continuation

Passed:

- `cargo fmt --all -- --check` after running `cargo fmt --all`
- `cargo check --locked --all-targets`
- `cargo clippy --locked --all-targets -- -D warnings`
- `npm --prefix desktop/frontend run typecheck`
- `npm --prefix desktop/frontend run lint` (exit 0; warnings only, mostly existing fast-refresh/set-state warnings)
- `npm --prefix desktop/frontend run test` — 125/125 passed (9 files, includes TagPicker interaction and organization/note service contract tests)
- `cargo test --locked` — 251 lib + 14 black-box passed, 0 failed, 1 ignored (clean full run)
- `python3 -B scripts/check-module-boundaries.py` and `scripts/check-docs.py` — passed
- `npm --prefix desktop/frontend run build` — passed with a non-fatal chunk-size warning

Rust tests:

- A full `cargo test --locked --lib` run reached 250 passed / 1 failed / 1 ignored. The only failure was the pre-existing concurrent onboarding initialization test (`left: 0, right: 1`).
- That exact test passed when rerun alone.
- The previously failing clipboard/template and two TUI tests now pass individually.
- Do **not** claim a clean full Rust test suite until a fresh full `cargo test --locked` run passes.

## Major incomplete scope — do not claim feature completion

1. **TUI organization/notes workflows are not implemented.** Existing TUI changes are compatibility/test repair only. There is no folder tree, tag workflow, note list/editor/reveal/pin workflow, organization filter UI, or attached-note UI in Ratatui.
2. **Desktop is now functionally complete for the core workflows** (2026-12 follow-up): TagPicker with inline create, FolderPicker, full TagManager (rename/color/merge/remove), folder move dialog, drag-and-drop folder movement and root drops, multi-select bulk credential move (atomic) and bulk tag assign/remove, notes toolbar folder/tag filters, full AttachedNotes open/reveal/copy/edit/pin/remove workflow, and safe Markdown preview. Remaining desktop polish gaps: context menus (hover actions cover the same workflows), drag-multi-selection, tree arrow-key navigation, visual/accessibility evidence, and raw-IPC probes.
3. **A real attached-note edit bug was fixed**: editing an attached note previously sent folder/tag patches the engine correctly rejects; those fields are now omitted for attached edits.
4. **Legacy migration is not implemented.** v1/v2 structured payload compatibility is read-compatible and upgraded only in the sense that organization data is additive v3, but there is no explicit verified-backup migration workflow mapping legacy context/service/item hierarchy into folders, no legacy tag migration, and no migration confirmation UI/CLI.
5. **Documentation is missing.** Required files do not yet exist: `docs/features/folder-management.md`, `tag-management.md`, `secure-notes.md`; architecture/contract/security/migration organization/note documents. Existing registry/parity/CLI/desktop/TUI docs are not updated.
6. **Cross-interface parity and CLI black-box coverage are missing.** Routes compile, but end-to-end CLI behavior, JSON contracts, confirmation semantics, note stdin behavior, desktop raw-IPC probes, and cross-process concurrency matrix are not verified.
7. **Performance/benchmark evidence is absent.** No synthetic large-tree/tag/note benchmarks exist.
8. **Security review is not complete.** In particular, review plaintext lifetime in IPC reveal responses, JS editor state, clipboard behavior, Tauri command capability granularity, audit behavior, legacy payload migration, and whether attached-note inheritance rules are consistently enforced.



## TUI implementation progress (newest first — read this section first)

A substantial Ratatui organization/notes implementation was added in the latest
session (uncommitted at time of writing or in the newest commit on the branch):

- `src/presentation/tui/state.rs`: `OrgState` (flattened folder tree rows,
  expand/collapse set, tree cursor, pane focus, folder/tag filters, tag list,
  notes projection, marks for bulk operations, pending scratch fields for
  staged picker flows), `View` (Credentials/Notes), `Pane` (Tree/List/Details),
  `ListPicker` generic picker dialog with `PickerPurpose` (move credentials,
  move folder, folder-remove strategy, assign/unassign/filter tags, merge
  source/target, note folder), `NoteEditor` multiline editor state
  (zeroizing buffer), ~33 new `TuiAction` variants, new `TextAction`/
  `ConfirmAction` variants, palette entries for every new action with real
  keybinding hints.
- `src/presentation/tui/app.rs`: `OrgServices` bundle (FolderService/
  TagService/NoteService constructed over the same `Arc<CredentialService>` in
  `src/commands/tui/command.rs`); `refresh_org`/`refresh_notes` loaders; tree
  navigation keys (j/k/h/l/Enter); notes-view keys; `dispatch` arms for all
  new actions; `submit_picker`/`finish_note_edit`; note create flow is
  title-dialog then multiline editor (Enter=newline, Ctrl+S/Ctrl+Enter=save,
  Esc=cancel); note edit of sensitive notes passes through an explicit
  authorization confirmation before content is loaded into the editor;
  credential list filtering now applies folder/tag/unfiled filters in
  `fetch_page`; bulk moves use marked credentials or the selected row with
  `expected_revision: None` (engine-side unchecked revisions — deliberate,
  since details are not loaded for marked rows; atomicity is still enforced
  by the single mutate transaction).
- Keybindings: normal mode gained b/N/v/V/f/U/u/F/w/g/G/X/M/O/C/W/x/A/z/T/a/y;
  details mode Y (create attached note) / Z (view credential notes); notes
  view has its own `notes_action_for_key` mapping (n/e/m/r/c/p/D/o/t/u).
  The architectural test `every_palette_action_is_reachable_from_a_keybinding`
  was extended (strengthened, not weakened) to also scan `notes_action_for_key`.
- `src/presentation/tui/screens/mod.rs`: three-pane credentials layout
  (tree/list/details) when width >= 140 columns, two-pane fallback below that
  (documented small-terminal adaptation); notes view two-pane layout; folder
  tree rendering with expand markers; note list/details rendering (content
  never rendered in details — only the reveal overlay); multiline note editor
  overlay; generic picker rendering.
- Verification at this point: `cargo clippy --locked --all-targets --
  -D warnings` clean, `cargo fmt --check` clean, TUI tests 38/38 pass. Full
  `cargo test --locked` was in progress when the session checkpointed — verify.

### Known TUI gaps / quality caveats (honest)

- The note editor is append/end-of-buffer style editing: no cursor movement,
  no mid-buffer insertion. Multiline entry works (Enter inserts newline,
  Backspace deletes) but it is basic. Improving cursor navigation is polish.
- No interactive TUI test harness exists for the new flows (state/palette
  unit tests only); service-level behavior is covered by engine integration
  tests, but key-dispatch-path tests for org actions are thin.
- Note format is always created as Plain; there is no TUI markdown toggle yet.
- Sensitive-state clearing on lock: `clear_reveal` exists for field reveals;
  note reveals use the same overlay so they clear identically, but verify
  lock/idle paths drop editor buffers (they do by zeroizing Drop, but no test).
- The tree is hidden below 140 columns; folder operations remain available
  through palette/pickers but tree navigation does not — acceptable
  documented adaptation, but consider a modal tree overlay for narrow widths.

## Remaining scope priority order (unchanged)

1. Verify full test suite + commit TUI milestone.
2. Legacy migration tooling (nothing started).
3. Desktop context menus (nothing started).
4. Raw Tauri IPC probes (nothing started).
5. Cross-interface parity matrix + verification.
6. Feature/architecture/contract/security/migration documentation.

## Technical cautions for the next agent

- Preserve `MaskedUpdate` keep/replace/clear semantics. Do not send untouched secrets back to the engine.
- Folder/tag/note metadata is encrypted because it lives inside the encrypted structured vault payload. Do not create plaintext indexes or browser persistence.
- Credential-attached notes inherit organization from their credential; direct folder/tag mutation is intentionally rejected by the note service.
- `FolderService::list` intentionally uses tri-state parent filtering (`None` all folders, `Some(None)` roots, `Some(Some(id))` children); the Clippy allowance is deliberate unless refactored to a named enum.
- Request-by-value Clippy allowances on service creation/removal methods are narrow style allowances because request ownership is part of the operation contract; do not broad-allow the crate.
- `NoteService::list_for_credential` is now used by desktop IPC, so the earlier dead-code warning should no longer be relevant.
- `desktop/capabilities/default.json` is untracked in the overall worktree because the broader desktop work is uncommitted, but it is required for the new commands.
- Do not push, tag, release, or commit without explicit user authorization.

## Recommended next sequence

1. Run a fresh full `cargo test --locked`; investigate any recurrence of the concurrent onboarding failure separately rather than weakening it.
2. Write the missing authoritative documentation and parity matrix entries based on actual implementation, explicitly marking incomplete interfaces.
3. Implement TUI folder/tag/note workflows over the same services. This is the largest missing mandatory surface.
4. Complete desktop gaps, beginning with AttachedNotes open/reveal/edit and the proper tag/folder pickers.
5. Add black-box CLI and raw-IPC tests for every new route/command, plus cross-process mutation/revision tests.
6. Design and implement explicit legacy organization migration with backup confirmation; do not silently mutate legacy data.
7. Perform security/reuse/parity review and then rerun all repository gates.


## FINAL INTEGRATION STATE (orchestrator, end of completion cycle)

All six remaining requirement areas were executed in this cycle through five
specialist agents plus orchestrator integration. Detailed per-area handoffs:
`.devin/agents/handoffs/feature-04-05-migration-tooling-handoff.md`,
`.devin/agents/handoffs/desktop-context-menus.md`,
`.devin/agents/handoffs/ipc-probe-results.md`,
`.devin/agents/handoffs/feature-04-05-documentation.md`.

### 1. Legacy migration tooling — IMPLEMENTED
`src/modules/migration/` + `kavrix migrate preview`/`migrate apply` (own
command folder). Context→root folder, service/group→child folder, items keep
identity and gain folder assignment, freeform tags→managed definitions,
legacy embedded item notes→credential-attached secure notes, group notes→
standalone notes in the derived folder. Malformed/oversized notes are per-note
conflicts and never silently dropped (opaque originals preserved). Verified
migration-scoped encrypted backup required before apply, explicit
confirmation, single atomic mutation, durable payload marker, post-migration
verification. LIMITATIONS: backup format is migration-scoped with no restore
workflow; no MongoDB evidence; skipped malformed notes cannot be re-migrated
without a future repair workflow.

### 2. Desktop context menus — IMPLEMENTED
All six required menu surfaces (folders, credentials, tags, standalone notes,
attached notes, multi-select) over shared handlers; zero duplicated logic;
one real accessibility defect found and fixed. 169/169 frontend tests.

### 3. Raw Tauri IPC probes — IMPLEMENTED (mock-runtime scope)
`src/infrastructure/ipc/probe_tests.rs` exercises the REAL generated invoke
handler (shared with production via extracted registration) through Tauri
mock-runtime IPC: real routing, real serde transport, real service
enforcement. Full probe matrix in the probe handoff. LIMIT: live-webview
ACL/capability enforcement cannot be proven under MockRuntime; onboarding
commands are not probeable (concrete Wry AppHandle). These are recorded as
explicit unverified items, not claimed.

### 4. Cross-interface parity — PARTIALLY IMPLEMENTED, architecturally bounded
`tests/org_parity.rs`: end-to-end CLI organization round-trip + six-process
concurrent mutation integrity (typed conflicts, zero corruption). The
operation-level parity matrix is documented in
`docs/features/interface-parity.md` and operation contracts. HONEST LIMIT:
direct CLI-vs-engine comparison is impossible because services are
`pub(crate)`; TUI/desktop parity is structural (same services), not
executable evidence. This is recorded in validation-evidence.md.

### 5. Documentation — IMPLEMENTED
9 new docs (features x3, architecture, contracts x2, security, migration),
16 updated. All describe actual behavior with implemented/verified/deferred
status. check-docs passes.

### 6. TUI note editor — IMPLEMENTED
Custom zeroizing grapheme-safe multiline editor (tui-textarea evaluated and
rejected for uncontrolled plaintext proliferation — evidence in the editor
handoff): full cursor movement, selection, undo/redo, bracketed paste,
dirty-protection, format toggle, safe markdown preview. 76/76 TUI tests.

### Orchestrator integration fixes beyond agent scope
- `tag_revision` hardcoded to 0 on assign/unassign/merge/remove receipts —
  now reports truthful revisions.
- Concurrent-conflict CLI errors surfaced as UNCLASSIFIED_FAILURE — added
  additive `REVISION_CONFLICT` error class (exit 19) outside the frozen
  legacy vocabulary; automation can now distinguish retryable conflicts.
- CLI `note copy` route was missing (TUI/desktop had copy) — implemented
  with --confirm/interactive authorization and 45s auto-clear; catalog now
  155 routes.
- Catalog count test updated for additive routes (legitimate expansion).
- Yanked transitive pin-project-lite 0.2.18 updated to 0.2.19 (cargo deny
  gate). Pre-existing unmaintained/unsound warnings (chrono, paste, lru)
  documented; they predate this work and have no available fixes in the
  transitive closure.
- `note add` remains deliberately fail-closed UNIMPLEMENTED: it is the
  legacy-shaped compatibility route (positional item + context/service
  hierarchy), consistent with the branch's legacy-compat development-preview
  state, NOT a Feature 04/05 modern-surface gap.

### Remaining unverified items (must not be claimed)
- Live-webview ACL enforcement, interactive PTY terminal sessions, real
  OS-clipboard behavior, MongoDB-backed organization/migration, non-macOS
  platforms, performance benchmarks, independent plaintext-lifetime security
  review of IPC reveal responses and JS editor state.

---

## Final validation evidence (commit `2daebf9`, end of completion cycle)

Executed against the final integrated tree:

- `cargo fmt --all -- --check` — clean
- `cargo clippy --locked --all-targets -- -D warnings` — clean
- `cargo test --locked` — **302 lib + 14 CLI black-box + 2 org-parity tests pass, 0 failed**, 1 ignored (live-MongoDB test). One earlier full-run flake in the concurrent-initialization black-box test did not reproduce in two subsequent full runs and in isolation; it is timing-sensitive concurrency evidence, monitored not weakened.
- `cargo build --locked --release` — pass (1m27s)
- `python3 -B scripts/check-module-boundaries.py` — pass
- `python3 -B scripts/check-docs.py` — pass
- `npm --prefix desktop/frontend run typecheck|lint|test|build` — pass; **169/169 frontend tests** (lint retains the accepted baseline of pre-existing `set-state-in-effect` warnings)
- `cargo deny --locked check all` + `cargo audit` — pass after pin-project-lite bump; remaining advisories are pre-existing transitive (chrono/paste unmaintained, lru unsound) with no fix in the transitive closure — documented, not regressions.

Independent security review of plaintext lifetimes, authorization
consistency, Tauri capabilities, and migration security was commissioned at
the end of the cycle (see `.devin/agents/handoffs/security-review-04-05.md`
when present). Its findings are the authoritative continuation input for any
residual security work before Feature 04/05 can be called verified-complete.

Commits: `cbe669d` (desktop core), `c45b3e2` (Ratatui workflows),
`2daebf9` (migration, context menus, editor, probes, parity, docs, fixes).
All work is local on `main-rust`; nothing pushed.

---

## Independent security review outcome (commit `79df501`)

The commissioned independent adversarial review
(`.devin/agents/handoffs/security-review-04-05.md`) found **0 critical, 4
high, 4 medium, 2 low** findings. All four highs remediated and regression-tested:

1. Desktop sensitive-note edit lacked the TUI-style risk confirmation — now
   gated in both the standalone screen and attached notes; revealed viewer
   content is never reused for edit without fresh confirmation.
2. Desktop sensitivity downgrade self-confirmed — now requires distinct
   explicit approval with consequence text before the engine receives the
   downgrade bit.
3. Desktop plaintext drafts persisted in React state after close — editor
   and parent copies now dropped on every close path (documented as
   reference dropping, not memory erasure).
4. Plaintext-bearing `Debug` on IPC reveal response types — redacted.
   TUI paste sanitization buffers zeroized.

Verified-correct controls confirmed by the review include: service-gated
reveal/copy before projection, metadata-only list responses, attached-note
inheritance enforcement, stdin-frame CLI content input, explicit Tauri
command registration without dangerous plugin permissions, inert markdown
rendering, encrypted-at-rest organization data with no plaintext indexes,
and the migration backup/atomic-publication path.

**Open items now carried as release-blocking decisions** (documented in
`docs/security/organization-security.md` and `docs/engineering/validation-evidence.md`):
renderer-attested confirmation needs a native/Rust-mediated design decision
before release; plaintext-lifetime residuals in IPC/JS/terminal layers are
inherent but must stay documented; `folder_update`/move capability
confusion; registered unsupported template commands; the missing unified
audit surface; migration recovery posture (no restore workflow).

Regression evidence: 7 new security tests in
`desktop/frontend/src/features/notes/security-regression.test.tsx`;
final gates — 302 lib + 14 black-box + 2 parity Rust tests, 176/176
frontend tests, fmt/clippy/typecheck/lint/build/module-boundaries/docs clean.

## Feature 04/05 honest status

All six mandated requirement areas are implemented with executable evidence.
The feature family is **not release-complete**: the release-blocking security
decisions above, the environmental evidence gaps (live-webview ACL,
interactive PTY, real OS clipboard, MongoDB, non-macOS platforms), and the
missing unified audit surface must be resolved first. Do not start Feature
06/07 work that depends on claiming these as done.
