# UI audit inventory

Scope: every implemented desktop screen and TUI view in this branch.
Audit date: 2026-12-05. Rules: `docs/design/`, AS-001..AS-020 in
`docs/engineering/ui-anti-slop-rules.md`.

Status vocabulary: **fixed** (changed and covered by the listed check),
**verified** (inspected, no defect found), **limited** (documented limitation).

## Desktop (`desktop/frontend/src`)

| Screen / component | Problems found | Changes | Verification |
| --- | --- | --- | --- |
| App shell (`App.tsx`) | Top button bar wrapped at narrow widths; backend failure was rendered as onboarding | shadcn `Sidebar` shell with icon collapse, tooltips, mobile sheet, vault identity, single Lock action; explicit error phase with Retry | typecheck, lint, frontend suite |
| Vault workspace + `ModeSwitcher` | None | Kept tablist semantics, roving focus, 60/68px segments, dirty-switch confirmation | `mode-switcher.test.tsx` |
| Credentials list | Arrow keys moved selection without moving focus; no roving tab stop | Selection moves focus and uses one tabbable row | frontend suite |
| Credentials paging | Bulk selection survived page changes invisibly | Selections are pruned to the visible page | frontend suite |
| Organization sidebar | Folder/tag management unavailable below `lg`; row actions hover-only | Sheet trigger below `lg` with filter summary; context menu is the single row-action surface | frontend suite |
| Credential details | Four badges per field; no empty fields state | Type badge plus one metadata line; explicit empty state | frontend suite |
| Credential editor / action / organize dialogs | None | Kept shared dialogs and exact-name destructive confirmation | frontend suite |
| Templates screen | New/Edit/Remove were enabled but always failed | Read-only statement; actions removed | updated screen test |
| Notes list / details | Pin icon had no accessible text | Visible icon plus `sr-only` label | frontend suite |
| Note editor | 85vh body cap stacked under header/footer | `dialog-body` moved to `DialogContent` | frontend suite |
| Attached notes | Count shown before load | Loading indicator; count only after load | frontend suite |
| Tag manager | Row overflowed at 320px; 16px color targets | Wrapping row, truncating badge, 24px swatch targets | frontend suite |
| Tag picker | Combobox missing `aria-controls`/`aria-activedescendant` | Full ARIA relationship and option ids | typecheck; clipping recorded as a limitation |
| Sensitive value | Reveal confirmation depended on copy policy (and vice versa) | Confirmation computed per action | frontend suite |
| Projects workspace | Environment chips duplicated `ToggleGroup`; stdout/stderr unsanitized | `ToggleGroup` with ordered selection; captured output sanitized | frontend suite |
| Variable editor | `Tabs` without tabpanels | `ToggleGroup` with labelled pressed state | updated screen test |
| Import environment | Cancel bypassed the busy guard and reset | All closes go through one guarded handler | frontend suite |
| Compare environments | Sheet could overflow with a large report | Sheet owns scrolling; no nested 85vh cap | frontend suite |
| Execution detail / usage | Arbitrary 11px type | `text-xs` micro-label | frontend suite |
| Usage screen | None beyond the type size | Kept real records, filters, drawer, timeline | frontend suite |
| Security screen + dialogs | Tall dialogs could exceed short windows; picker rejection unhandled | Bounded scrolling bodies; picker errors surfaced | frontend suite |
| Storage screen | False "No profiles/vaults" while loading; mismatched control heights | Loading states; 28px rename field | `StorageScreen.test.tsx` |
| Onboarding shell and steps | Completion rows showed a success icon for unverified checks; stale "no desktop screens" copy; overlay had no focus ownership; raw popover trigger; misleading "Automatic" badge | Per-state icons, current copy, focus trap for the non-dismissable overlay, `Button` trigger, badge removed | onboarding flow tests |
| Unlock screen | None | Verified: masked input, advanced section, real loading/error states | frontend suite |

## TUI (`src/presentation/tui`)

| View / component | Problems found | Changes | Verification |
| --- | --- | --- | --- |
| Credential table, details fields, folder tree, note list | Selection could scroll out of a long list | Fixed-height windows keep the selection visible | TUI unit tests |
| Single-line text dialogs | Append/backspace only; no cursor | Grapheme-safe cursor, Left/Right/Home/End/Delete, horizontal window | new state tests |
| Reveal overlay | Capped at 30 lines with no scrolling; closing a note reveal landed in credential Details | Scrollable window with range hint; the opening mode is restored | new state test, TUI suite |
| Projects / Usage screens | Forked `window_start` and `pane_block` | Consolidated into `components` | TUI suite |
| Credential list focus | List border could show focus while the tree was focused | Focus follows the active pane | TUI suite |
| Palette | Hint advertised `j/k` while those keys type into the filter | Hint says `Up/Down` | TUI suite |
| Keymap hint bar | Compact tier clipped between 56-77 columns | Third minimal tier | TUI suite |
| Theme / glyphs | Dirty marker was a literal glyph outside the theme | `Glyphs::dirty` with ASCII fallback | theme tests |
| Event loop | Full redraw every 500 ms while idle | Redraw only after input or resize | TUI suite; no timing benchmark |
| Note editor | None | Verified: grapheme-safe editing, word movement, undo/redo, wrap, preview | `note_editor` tests |
| Security / help / palette overlays | None beyond short-terminal clipping | Clipping at heights below the documented 80x24 minimum recorded as a limitation | TUI suite |

## Final independent review pass

Two read-only reviewers re-read the complete desktop and TUI diffs after the
first pass. Findings fixed in this pass:

- Desktop managed execution: consent is bound to the exact command inputs
  (environments, executable, argv, timeout) and cleared after every run, so an
  edited command needs fresh authorization before values are injected again.
- Desktop argv parsing keeps intentional leading/trailing spaces and drops
  only empty lines.
- Desktop variable removal: a failure renders inside the confirmation dialog
  instead of the page alert hidden behind the modal.
- Desktop `ModeSwitcher`: roving focus moves only when the switch is applied;
  a guarded switch keeps focus on the selected tab.
- Desktop sidebar brand is no longer a focusable control without an action,
  and the fields empty state sits outside the `role="list"` container.
- TUI reveal copy: a note reveal copies the note through the authorized note
  service instead of falling through to credential details and copying an
  unrelated credential field.
- TUI palette hints now match the `E`/`B` folder bindings, and the palette
  invariant test checks single-character hints against real bindings.
- TUI folder tree and secure-note list use the same fixed-height window as the
  credential list, so `g`/`G` selection stays visible.
- TUI reveal scrolling clamps to the last visible window, and the multiline
  dialog keeps its cursor visible while rendering only the visible rows.

## Automated enforcement

`python3 -B scripts/check-ui-anti-slop.py` rejects decorative emoji in UI
source, raw Tailwind palette utilities, `transition-all`, `backdrop-blur`,
gradients, arbitrary pixel type sizes, and literal `Color::` outside the TUI
theme. It supplements, and does not replace, the manual checklist.

## Remaining limitations

- The desktop was verified through typecheck, lint, tests and build, not a
  live Tauri window; no pixel-level visual review was performed.
- The TUI was verified through `TestBackend` unit tests, not an interactive
  PTY session.
- No Windows or Linux UI evidence was produced on this macOS host.
- `TagPicker` suggestions can still clip inside an overflowing dialog body.
- Overlays can clip below the documented 80x24 TUI minimum.
