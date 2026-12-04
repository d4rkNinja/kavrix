# Desktop right-click context menus handoff (feature 04/05 desktop polish)

## Scope and canonical role

Canonical role followed: `.devin/agents/desktop-agent.md` (Tauri IPC and React integration), executed under the `heavy-task-agent` delegation profile.

Bounded scope: implement right-click context menus in `desktop/frontend/` for
credentials (single + multi-selected), folders, tags, standalone secure notes, and
credential-attached notes, closing the "Desktop context menus" gap recorded in
`.devin/agents/handoffs/feature-04-05-organization-notes.md`. Feature IDs:
`KAV-CRED-008` (folders), `KAV-CRED-009` (tags), `KAV-CRED-010` (notes).

Hard constraints honored:

- No new IPC commands, no Rust changes, no commits — everything is inside
  `desktop/frontend/src/`.
- No parallel handler logic: every menu item invokes the exact screen-level
  handler, shared dialog, or shared operation helper the pre-existing hover
  actions / detail-pane buttons / bulk-action bar use.
- Destructive operations reuse the existing confirmation dialogs; nothing was
  weakened to make tests pass.
- No spec-required operation was missing from the frontend service layer; nothing
  had to be invented or deferred.

## Implementation notes

### Shared extraction (prerequisite refactors)

- `features/organization/operations.ts` (new): shared invocation helpers —
  `TAG_COLORS` palette, `updateTagColor`, `moveCredentialsToFolder` (single typed
  `credential_bulk_move` IPC for one or many credentials, per-credential revision
  preconditions), `mutateTagsOnCredentials` (per-credential loop because the engine
  exposes per-credential tag association mutation; partial failures are aggregated
  and surfaced, never hidden).
- `features/credentials/components/CredentialActionDialog.tsx` (new): the
  rename/duplicate/remove confirmation dialog extracted from the details pane,
  including the exact-name removal confirmation. Now hoisted in
  `CredentialsScreen` and shared by the details-pane buttons and the row menu.
- `features/organization/components/CredentialOrganizeDialog.tsx` (new): the
  move/tags dialog extracted from `BulkActionsBar`, hoisted in
  `CredentialsScreen`, shared by the bulk bar and the row menu.
- `BulkActionsBar.tsx`: refactored to a thin invocation surface
  (`onOrganize(kind, items)`, `onMoveToRoot(items)`, `onClear()`); zero logic
  duplication with the menu.
- `CredentialDetailsPane.tsx`: `CredentialActions` now only reports
  `onAction(kind, target)`; `CredentialDetailsPane` gained the required prop
  `onCredentialAction` (wired in `CredentialsScreen`).

### Menus delivered

- **Credential rows** (`CredentialRowContextMenu.tsx` + `CredentialList`):
  single mode — Open, Edit fields…, Rename…, Duplicate…, Move to folder…,
  Move to vault root (disabled at root), Add tags…, Remove tags… (disabled when
  untagged), Remove… (destructive variant). Multi mode (row inside the
  multi-selection) — exactly the bulk-action bar operation set: Move to folder…,
  Move to vault root (disabled when all at root), Add tags…, Remove tags…,
  Clear selection, plus a count label. Selection standardization: opening the
  menu selects the row; the multi-selection is preserved exactly when the row
  participates in it, otherwise it collapses to just the row.
- **Folder rows** (`OrganizationSidebar`): Filter by folder / Clear filter
  (context-sensitive), New subfolder (parent prefilled), Rename…, Move to new
  parent… (shared `FolderMoveDialog`), Move selected credential here (only when
  a credential is selected), Remove folder… — destructive items route through
  the existing strategy AlertDialog (`empty`/`move-contents-to-parent`/
  `move-contents-to-root`/`recursive`; `confirmed: true` only for the explicit
  recursive choice). No folder-description menu item: that workflow does not
  exist anywhere in the frontend, and the spec limits menus to existing
  workflows.
- **Tag badges** (`OrganizationSidebar`): Filter by tag / Clear filter,
  Rename… (same editor as the double-click workflow), Change color submenu
  (shared `TAG_COLORS` palette + `updateTagColor` helper, clear-color included),
  Merge into another tag…, Remove tag…. Merge/remove open `TagManagerDialog`
  with a new `focusAction` mechanism that engages the exact merge/remove
  confirmation the manager's own row buttons produce, resolved against the
  freshly loaded tag (never a stale revision).
- **Standalone note rows** (`SecureNotesScreen`): Open, Edit…, Rename…,
  Reveal content…, Copy content…, Pin/Unpin, Folder & tags…, Remove….
  Reveal/copy/remove route through the existing AlertDialog confirmations;
  plaintext operations never fire before explicit confirmation.
- **Credential-attached note rows** (`AttachedNotes`): same set minus
  Folder & tags… — attached notes inherit their credential's organization and
  the engine rejects direct folder/tag mutation (verified in
  `src/modules/credential/note/mod.rs`: non-`Keep` folder/tag masked updates
  error for attached notes). Rename passes the credential reference so the
  engine scopes the mutation; the standalone-screen rename deliberately omits
  it (note ids are unique; justified in a code comment).
- New shared dialogs: `NoteRenameDialog` (title-only `note_update`, never loads
  content) and `NoteOrganizationDialog` (folder/clearFolder + full replacement
  tag list over the same typed `note_update` operation the editor uses).

### Real defect found and fixed during testing

`AttachedNotes` "Reveal content…" originally opened the viewer dialog and the
confirmation alert in the same commit; base-ui then aria-hid the confirmation
(the element the user must interact with), a genuine accessibility defect.
Fixed: the menu item opens only the confirmation; the viewer opens after the
confirmed reveal completes, so the two modal layers never compete.

### Platform behavior facts (verified by spike tests, since removed)

- `components/ui/context-menu.tsx` is built on `@base-ui/react` v1.9.0 (there
  is no radix dependency). Menu items render `role="menuitem"`; triggers accept
  a `render` prop so the row element itself is the trigger — list layout and
  drag-and-drop (`application/x-kavrix-credential-id`) are unchanged
  (regression-tested).
- Keyboard invocation (ContextMenu key / Shift+F10) is inherited: browsers
  synthesize `contextmenu` on the focused element, rows are focusable buttons
  (in `AttachedNotes` the focusable inner buttons bubble the event to the
  trigger row). This is best-effort platform behavior, not a custom keymap.
- jsdom specifics codified in tests: an open menu aria-hides the background
  (close with Escape before asserting background state); `ContextMenuLabel`
  must be wrapped in `ContextMenuGroup` or base-ui throws; submenu hover uses
  fireEvent because userEvent hit-testing conflicts with floating-ui's
  transitional `pointer-events` in jsdom.

## Files changed (all inside `desktop/frontend/src/`)

Created:

- `features/organization/operations.ts`
- `features/credentials/components/CredentialActionDialog.tsx`
- `features/credentials/components/CredentialRowContextMenu.tsx`
- `features/organization/components/CredentialOrganizeDialog.tsx`
- `features/notes/components/NoteRenameDialog.tsx`
- `features/notes/components/NoteOrganizationDialog.tsx`
- `features/credentials/context-menu.test.tsx` (16 tests)
- `features/organization/context-menu.test.tsx` (15 tests)
- `features/notes/context-menu.test.tsx` (13 tests)

Modified:

- `features/credentials/components/CredentialList.tsx`
- `features/credentials/components/CredentialDetailsPane.tsx`
- `features/credentials/screens/CredentialsScreen.tsx`
- `features/credentials/screens.test.tsx` (adjusted for the new required prop)
- `features/organization/components/BulkActionsBar.tsx`
- `features/organization/components/OrganizationSidebar.tsx`
- `features/organization/components/TagManagerDialog.tsx`
- `features/notes/screens/SecureNotesScreen.tsx`
- `features/notes/components/AttachedNotes.tsx`

Nothing outside `desktop/frontend/` was touched by this work. The modified
Rust/TUI files visible in `git status` pre-date this task (documented in the
feature-04-05 handoff).

## Verification evidence

Commands run in `desktop/frontend/`:

- `npm run typecheck` (`tsc -b`): **passed, 0 errors**.
- `npm run lint`: **passed, 0 errors**; 35 warnings, all the pre-existing
  `react-hooks/set-state-in-effect` dialog-initialization pattern used
  throughout the codebase (`CredentialEditor`, `TagManagerDialog`, …). No new
  warning categories introduced.
- `npm run test`: **passed — 169/169 tests in 12 files** (was 125/125 in 9
  files before this work; +44 context-menu tests in 3 new files, zero
  regressions).
- `npm run build`: **passed**; the >500 kB chunk-size notice is the
  pre-existing informational warning.

Test evidence highlights:

- Shared-handler wiring is asserted behaviorally, e.g. the row-menu rename and
  the details-pane rename button open the same dialog instance and call
  `service.rename` with identical payloads; the single-row move and the bulk
  bar open the same "Move credentials" dialog; removal never fires before the
  exact-name confirmation; tag merge/remove items engage the manager's own
  confirmation dialogs.
- Disabled states verified: move-to-root at vault root, remove-tags when
  untagged, reveal when already revealed.
- Multi-select semantics verified: preservation inside the selection, collapse
  outside it, clear-selection, atomic bulk move with per-credential expected
  revisions.
- Attached-vs-standalone note item visibility verified both ways.

## Limitations and unresolved decisions

- No visual/browser or screen-reader evidence: jsdom proves structure and
  behavior, not rendered positioning, nested-menu pointer geometry, or real
  platform keyboard synthesis inside the Tauri webview. A production-webview
  pass remains part of the broader desktop evidence gap already recorded in
  the feature-04-05 handoff.
- The tag color submenu is mouse-oriented; keyboard users can still reach every
  color through the tag manager row buttons (unchanged workflow).
- Context-menu keyboard invocation depends on the platform/webview
  synthesizing `contextmenu`; no custom keybinding was added (deliberate — no
  parallel input handling).
- Work is uncommitted, per instructions. No commits, pushes, or tags.
