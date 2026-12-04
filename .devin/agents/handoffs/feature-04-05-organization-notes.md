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
