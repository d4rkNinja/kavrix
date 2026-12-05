# UI component consolidation

Audit date: 2026-12-05. Scope: `desktop/frontend/src` and `src/presentation/tui`.

## Desktop inventory

- One library: shadcn/ui (base-nova) in `src/components/ui/`, 63 generated
  components. No second UI library, no CSS framework beyond Tailwind v4.
- Icons: `lucide-react` only. Font: Geist Variable only.
- Feature components (69) live under `features/*/components` and screens
  under `features/*/screens`; shared primitives stay in `components/ui`.

## Import audit (used by app code)

Frequently used: button (45 files), input (29), alert (29), label (28),
badge (27), dialog (17), alert-dialog (13), skeleton (10), checkbox (10),
textarea (7), scroll-area (6), collapsible (6), select (5), field (5),
empty (5), card (5), tooltip (4), context-menu (4), popover (3),
native-select (3), table (2), sheet (2), separator (2), dropdown-menu (2),
tabs (1), switch (1), radio-group (1), progress (1), input-group (1),
command (1), spinner (1), pagination (1).

Installed but not imported by app code: accordion, aspect-ratio, attachment,
avatar, breadcrumb, bubble, button-group, calendar, carousel, chart,
code-block, combobox, direction, drawer, hover-card, input-otp, item, kbd,
marker, menubar, message, message-scroller, navigation-menu, pagination,
questionnaire, resizable, sidebar, slider, toast, toggle,
toggle-group, trace.

## Decisions

1. **No new UI library.** Sonner is not installed; the existing `toast`
   primitive is the sanctioned transient feedback if toasts are needed.
   Do not add a data-table package; `Table` + cursor pagination is enough.
2. **Unused library files are not dead app code.** They are generated
   library surface. Do not import one without a concrete screen need; do not
   delete them merely to reduce count.
3. **One primitive per job.** See `docs/design/component-usage.md`. New
   feature wrappers must express product behavior, not restyle a primitive.
4. **Dialogs:** `AlertDialog` only for destructive confirmation, `Dialog` for
   focused forms/decisions, `Sheet` for entity details and long context.
5. **Tables:** one table pattern (toolbar + Table + row context menu +
   explicit empty/error). Usage and credentials must not diverge in density.
6. **TUI:** no component library; the shared vocabulary is `Theme`,
   layout/status/hint helpers, and dialog shells in `presentation/tui`.
   Screens must not hardcode `Color::` or border styles.

## Known gaps to close in the polish pass

- `spinner` and `pagination` are now adopted for genuine loading and paging
  states; do not hand-roll those states again.
- `toast` is unused; either adopt it for transient success or keep inline
  alerts consistently. Do not mix both for the same event.
- `hover-card`/`kbd` are unused; use `kbd` for shortcut hints if shortcuts
  are rendered, `hover-card` only for rich help.
- The TUI theme now exposes semantic styles and ASCII glyphs centrally;
  screens must not add literal colors or emoji markers.
- `TagPicker` still composes its own chip input around `Input`; it carries
  the full combobox ARIA relationship but its suggestion list is not portaled,
  so a picker opened near the bottom edge of a scrollable dialog can clip.
  Revisit with `Combobox` when its multi-select chip contract fits.

## Second pass (2026-12-05)

- **App shell:** the six top-bar destinations moved into the installed
  `Sidebar` (`collapsible="icon"`, `SidebarRail`, tooltips when collapsed,
  mobile `Sheet`, `Ctrl/Cmd+B`). One sidebar, one content area; the vault id
  is shown in the footer and header, and `Lock` lives once in the footer.
- **Mode switcher:** unchanged; it remains the only Credentials/Projects
  control.
- **Variable editor:** the Direct value / Credential reference switch was a
  `TabsList` with no `TabsContent` (dangling `aria-controls`). It is now a
  single-select `ToggleGroup` with `aria-pressed` and a labelled group.
- **Run builder:** hand-rolled environment chips were replaced with a
  multiple `ToggleGroup`; press order is preserved and shown as an index
  because the engine receives environments in order.
- **Templates:** the New/Edit/Remove buttons only ever produced an
  "unsupported" error. They are removed; the screen states that built-in
  templates are read-only instead of shipping dead actions.
- **TUI:** `window_start`/`pane_block` consolidated into
  `presentation/tui/components`; screens import them instead of forking.
- **Motion:** added `components/view-transition.tsx`, a reduced-motion-aware
  200 ms opacity entrance for unlock/onboarding phase swaps and workspace view
  changes. Credential rows gained active-press feedback; the unlock busy state
  and startup screen now use `Spinner`; the unlock disclosure lost its
  placeholder-style dashed border and the startup tile lost its decorative
  shadow.
- **Enforcement:** `scripts/check-ui-anti-slop.py` mechanically rejects
  emoji, raw palette utilities, `transition-all`/`backdrop-blur`/gradients,
  arbitrary type sizes, and literal `Color::` outside the TUI theme.
