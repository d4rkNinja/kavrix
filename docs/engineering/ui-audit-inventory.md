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
| Shell titlebar + interactive surfaces | No persistent light/dark control; several custom rows/cards/disclosures had invisible, inconsistent, or text-only hover feedback | Titlebar theme toggle through the centralized appearance hook; `bg-hover` plus reduced-motion guards on window controls, sidebar rows/chips, appearance cards/swatches, tabs, storage cards, dashboard drilldowns, and advanced disclosures | `app-titlebar.test.tsx`; typecheck, lint, frontend suite |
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

## Follow-up audit pass

A second full pass re-reviewed every desktop screen and TUI view against the
quality references (Linear, Raycast, 1Password, GitHub Desktop) while keeping
the Kavrix identity. Entries below record this pass; earlier rows are kept as
history.

### Desktop

| Screen / component | Source | Problem | Correction | Verification |
| --- | --- | --- | --- | --- |
| Usage | `features/projects/screens/UsageScreen.tsx` | Sorting a table header reordered only the ten rows already on the page, and the table rendered its own pager inside a second external pager | The table receives the whole filtered set, sorts and pages it once, and the external pager was removed | `UsageScreen.test.tsx` (8 tests, including full-set sorting over 12 rows); typecheck |
| Shared data table | `components/ui/advanced-data-table.tsx` | A filter or page-size change could leave the current page past the end and render an empty page; viewport-keyed breakpoints and a second table system | **Deleted** (2026 floating-shell pass): the component had zero feature imports and duplicated the `Table`/`DataTable` primitives, which now own fill-vs-wide scrolling | frontend suite; typecheck |
| Project navigation | `features/workspace/ProjectNavigation.tsx` | Bypassed the sidebar primitives, hid all projects when collapsed, repeated count/star decoration, and used `aria-current="true"` | Rebuilt on `SidebarGroup`/`SidebarMenuButton` with tooltips and `aria-current="page"`; counts and star removed | typecheck |
| Project details | `features/projects/screens/ProjectsScreen.tsx` | Raw project, vault, and default-environment ids were the primary content | Operator-facing facts first; ids moved behind a "Technical details" disclosure, default environment shown by name | typecheck |
| Credential reference picker | `features/projects/components/CredentialReferencePicker.tsx` | Silently searched only the first 100 credentials | The truncation is disclosed with the returned and total counts | typecheck |
| Credential list | `features/credentials/components/CredentialList.tsx` | A filtered-empty list claimed "No credentials yet" and offered creation | Distinguishes filtered-empty, explains it, and offers "Clear filters" | `screens.test.tsx` (28 tests) |
| Credential usage | `features/credentials/components/CredentialUsageSection.tsx` | Nested card, count badge, and status badges | Flat section with a divider, no badges; states that usage metadata is unavailable when no reader is wired | `credential-usage.test.tsx` |
| Donut chart | `features/dashboard/shared/DonutChart.tsx` | Unbounded slices repeated the muted fallback color | Ranks, caps at 8 slices, groups the rest as Other, and says so | typecheck |

### TUI

| View / component | Source | Problem | Correction | Verification |
| --- | --- | --- | --- | --- |
| Frame layout | `presentation/tui/screens/mod.rs` | Content, status, and hint rows indexed a stale five-row layout after the navigation row was consolidated; one index was out of bounds | Content `rows[1]`, status `rows[2]`, hint `rows[3]` | TUI suite |
| Navigation row | `presentation/tui/screens/mod.rs` | At 80 columns the vault indicator competed with destinations and Security was truncated to `S Se...` | The session indicator moved to the status row; the narrow tier uses shorter labels and tighter separators, keeping every destination whole | `minimum_terminal_navigation_keeps_every_destination` |
| Help overlay | `presentation/tui/screens/mod.rs`, `app.rs` | Taller than 80x24 with no scroll path, so the close hint could be clipped | Scrolls with `j/k`, `PageUp/PageDown`, `Home/End`; the close hint and position are pinned in a footer | `help_scrolls_at_the_minimum_terminal_and_keeps_close_visible` |
| Security return key | `presentation/tui/app.rs` | Global `S` intercepted the security view's advertised return key | Security owns `S` while it is open; a focused helper preserves every other global destination | `security_view_owns_the_s_key_as_its_return_binding` |
| Security screen | `presentation/tui/screens/security.rs` | Cryptographic identifiers and KDF bounds dominated the page | Protection status and next actions first; suite, key-file, and model details behind the `d` disclosure | `security_disclosure_hides_crypto_until_requested` |
| Help text | `presentation/tui/keymap.rs` | Help key spellings carried macro quoting (`'R'`) and were duplicated per binding | Keys are derived from the physical key code; help groups are built from the same descriptors that route input | `keymap` tests |
| Theme | `presentation/tui/theme/mod.rs` | Body and hint text forced white/dark-gray, unreadable on light terminals | Reset foreground preserved, hints use the dim modifier, and the unused rule glyph was removed | theme tests |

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

## Token consolidation + density pass (2026-12-09)

A six-auditor investigation (CSS architecture, measured layout, token
architecture, component consistency, route layout, Unslop visual) found the
UI still carrying accumulated spacing: sidebar panel → page title measured
40px (16px shell gutter + 24px page inset), a 139px header block, triple
detail-pane geometries, dead tokens, and density wired to only some
controls. Consolidation decisions (code truth wins over stale docs):

| Area | Change | Verification |
| --- | --- | --- |
| Spacing tokens | `--spacing-page-x` 12px / `-lg` 16px flat (no lg step), `--spacing-section*`, `--spacing-panel*`; shell gutter 16px → 8px. Layout primitives are the single owner; feature `px-5`/`lg:px-6` literals removed | `scripts/check-design-consistency.py`; measured sidebar→title 24px @≥1024 (was 40), 20px @800 (was 36) |
| Typography roles | `--text-page-title`/`--text-section-title`/`--text-metric`; dashboards raised 18px → shared 24px `text-page-title`; metric figures `font-bold` → `font-medium`; `text-[0.8rem]`/`text-[0.625rem]` literals removed | design-consistency gate; screenshots |
| Motion/layer primitives | `--motion-*` (100/140/150/200/240ms), `--ease-*`, `--layer-popover/modal` in a plain `:root` block; drawer/toast/navigation-menu/message-scroller outliers tokenized; OTP caret blink reduced-motion guarded | design-consistency gate (dead-token check included) |
| Radius | `rounded-control/surface/overlay` aliases; all `rounded-[min(...)]` caps removed | design-consistency gate |
| Density | Default Button/Toggle/Input/Select/NativeSelect/InputGroup heights consume `--density-control`; textarea `min-height` collapse bug fixed; `--density-nav`/`--density-gap` dead tokens deleted; dialog padding stays 16px (docs corrected) | screenshots at both densities via final review |
| Shell | Sidebar surface stepped one step (`--sidebar` #E3E3E0 light / #151515 dark) so the float reads on dark; container/gap track widths = panel + gaps so `--sidebar-width` means the panel (256px); workspace header folded to a compact centered `h-9` strip; collapsed vault state = shield glyph + title/aria-label, never color alone | measured audit; screenshots |
| Dialogs | `DialogContent` `size` prop (sm/default/md/lg/xl/2xl/3xl/full); all ad-hoc `sm:max-w-*` width overrides in features replaced 1:1 | design-consistency gate; final review opens representative dialogs |
| Pages | Detail panes uncapped (`max-w-3xl mx-auto` removed); Security/Storage `max-w-6xl` caps removed; Storage Refresh moved into PageHeader actions (dead band deleted); Usage/Projects/Inventory tables get `overflow-x-auto` wrappers; alert gutters unified to page tokens; LoadingScreen delegates to SplashScreen (drift removed) | measured audit (no overflow 760–1920); screenshots |
| Checkbox | Indeterminate state renders a dash; VariableTable select-all passes `indeterminate` on partial selection (`aria-checked="mixed"`, dash visible — verified at runtime) | frontend suite; final review + runtime probe |
| Gates | New `scripts/check-design-consistency.py` (gutter literals, arbitrary type, `ring-[3px]`, radius caps, `transition-all`, off-scale durations, `font-bold` figures, dead motion/layer tokens) | exits 0 |

Known remaining items (unchanged by this pass, tracked for a follow-up):
duplicate Kavrix wordmark (titlebar + sidebar), saturated tag-pill brightness
(`network 1`), dashboard symmetric card grid, Projects empty-state voids.
(The rogue `advanced-data-table` was deleted in the floating-shell pass.)

## Floating-shell + Unslop pass (2026-12-09)

Baseline screenshots were captured from the dev-only web preview
(`preview.html` + `src/dev/mock-ipc.ts`, safe synthetic data) at 1920, 1440,
1280, 1024, 800, and the 760px window minimum, in both modes, expanded and
collapsed. The Tauri window itself was not launched; see limitations.

| Area | Problem found | Change | Verification |
| --- | --- | --- | --- |
| Shell (`App.tsx`, `sidebar.tsx`) | Floating-card sidebar on a separate gray panel; collapse preference in `document.cookie` (unreadable in the Tauri origin, so never actually persisted) | Integrated flush sidebar on the continuous outer background with one floating workspace surface (12px gap/insets, 12px radius, `--shadow-workspace`); preference in vault-independent localStorage (`kavrix.sidebar.v1`, drag width `kavrix.sidebar-width.v1`), read before first paint | Preview screenshots expanded/collapsed; frontend suite |
| Shell header | No product identity row; vault plane occupied the top slot and vanished in the icon rail | Kavrix mark + wordmark + collapse control row; vault selector and mode tabs below as full controls that render centered icon-only when collapsed | Screenshots expanded/collapsed (vault dot marks unlocked state) |
| Navigation rows | `data-active:font-medium` bold-shift; no signature | 34px rows at the `--shell-nav-height` token in all densities, 10px icon gap, hover/active surface steps, focus ring; 2x2 Dot Matrix accent mark on the active row only | Screenshots both modes; `mode-switcher.test.tsx` |
| Workspace header | Full-bleed bordered bar duplicating page chrome | Quiet breadcrumb strip (location context, not a second `h1`) over the floating shell background | Screenshots |
| Credentials-mode nav | Buttons at 28px (`size="sm"`) vs 32px sidebar rows; labels had no tooltip path when collapsed | Shared `--shell-nav-height` rows with `title` tooltips when collapsed; folder rows unchanged | Screenshots collapsed/expanded |
| Foundation primitives | `transition-all` on toggle/switch/navigation-menu/input-otp; arbitrary switch track sizes (`18.4px`/`24px`); `animate-pulse` skeleton without reduced-motion guard | Named transitions (`colors`/`transform` only); switch track on scale (`h-5 w-9`, thumb travel preserved); skeleton keeps pulse with `motion-reduce:animate-none` | `check-ui-anti-slop.py` passes (exit 0); typecheck; lint 0 errors |
| Type/copy (Unslop) | Uppercase tracked section labels; `tracking-widest` on masked secret value; page title line-height off-scale | Sentence-case labels (`Protection matrix`, `Active` chip, appearance preview); masked value untracked; `PageHeader` title on the 24/32 scale | Grep-verified; screenshots |
| Motion CSS | `!important` motion overrides in `index.css` | Overrides removed; media/`data-motion` rules now rely on normal specificity | Anti-slop gate; suite |
| Mode tabs | Labels truncated ("Creden…") at 15.5rem sidebar width | Sidebar widened to the 256px ceiling; segmented padding/gap trimmed to the token rhythm; `whitespace-nowrap` instead of exact-fit truncation; measured fit 64/64px via computed styles | CDP probe + screenshots |

## Remaining limitations

- The desktop was verified through typecheck, lint, tests and build, not a
  live Tauri window; no pixel-level visual review was performed.
- The TUI was verified through `TestBackend` unit tests, not an interactive
  PTY session.
- No Windows or Linux UI evidence was produced on this macOS host.
- `TagPicker` suggestions can still clip inside an overflowing dialog body.
- Overlays can clip below the documented 80x24 TUI minimum.
- On this Windows host the Python documentation, module-boundary, and
  anti-slop scripts could not run because no working Python interpreter is
  installed.
- `cargo test --locked` on this Windows host has 70 failures, all in
  `infrastructure::onboarding_integration_test`. Owner-only initialization
  locking is implemented only for Unix, so onboarding initialization fails
  closed on Windows. This is a platform limitation unrelated to presentation
  work and was not worked around.
