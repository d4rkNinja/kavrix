# UI component consolidation

Audit date: 2026-12-05. Scope: `desktop/frontend/src` and `src/presentation/tui`.

Update 2026-12-07 (Dot Matrix appearance system):

- New `src/features/appearance/`: versioned appearance config
  (`config.ts`), context + provider, locally bundled fonts (`fonts.css`),
  and the Settings → Appearance screen. Appearance persists to
  vault-independent `localStorage` only and applies through `data-*`
  attributes on `<html>`.
- New `src/components/matrix/`: dot-matrix visualization primitives
  (`MatrixNumber`, `SegmentedProgress`, `PixelHistogram`, `HealthMatrix`,
  `DotGridLoader`, `OutcomeStrip`). Geometry is declared as `@utility`
  classes in `index.css`; these are the sanctioned dot-matrix/pixel
  visualizations — do not hand-roll new dot rendering per screen.
- Fonts are no longer Geist-only: Doto, Pixelify Sans, Inter, IBM Plex
  Sans, JetBrains Mono, Geist Mono, IBM Plex Mono are bundled locally via
  Fontsource (SIL OFL each); selection is centralized in the appearance
  config, never per-screen font classes.
- Settings is now a shell (`features/storage/screens/SettingsScreen.tsx`)
  with Vault storage and Appearance tabs; the former `StorageScreen`
  content lives in `StoragePanels.tsx` behind a kept re-export.
- The shell titlebar owns the quick light/dark toggle. It uses
  `useColorTheme()` and the shared ghost icon `Button`; onboarding no longer
  carries a separate phase-local theme control.
- Theme tokens are Carbon/Paper hex values with accent variants and
  independent security-status tokens (`--status-*`); accent changes never
  recolor security statuses.

## Desktop inventory

- One library: shadcn/ui (base-nova) in `src/components/ui/`, 63 generated
  components. No second UI library, no CSS framework beyond Tailwind v4.
- Icons: `lucide-react` only. Fonts: three layers (display/interface/
  technical) bundled locally via Fontsource; see the 2026-12-07 update.
- Feature components (69) live under `features/*/components` and screens
  under `features/*/screens`; shared primitives stay in `components/ui`.

## Import audit (used by app code)

Frequently used: button (45 files), input (29), alert (29), label (28),
badge (27), dialog (17), alert-dialog (13), skeleton (10), checkbox (10),
textarea (7), scroll-area (6), collapsible (6), select (15), field (5),
empty (5), card (5), tooltip (4), context-menu (4), popover (3),
table (2), sheet (2), separator (2), dropdown-menu (2),
tabs (1), switch (1), radio-group (1), progress (1), input-group (1),
command (1), spinner (1), pagination (1).

Installed but not imported by app code: accordion, aspect-ratio, attachment,
avatar, breadcrumb, bubble, button-group, calendar, carousel, chart,
code-block, combobox, direction, drawer, hover-card, input-otp, item, kbd,
marker, menubar, message, message-scroller, native-select, navigation-menu,
pagination, questionnaire, resizable, sidebar, slider, toast, toggle,
toggle-group, trace.

Update 2026-12-07 (select consolidation): every application dropdown now
uses the styled `select` primitive. The folder pickers, folder create/move
and removal dialogs, tag merge target, note format, custom-field type,
boolean replacement, and the data-table rows-per-page control migrated off
`native-select` and the one raw `<select>`. Empty-string engine values
(vault root, unset merge target) cannot be item values in the Base UI
select — a value serializing to `""` is treated as "no selection" — so the
vault root uses the stable `FOLDER_ROOT_VALUE` sentinel exported from
`FolderPicker`, mapped back to `""` at the presentation boundary, and the
merge target uses placeholder semantics with no empty item. Because
`<SelectValue>` prints the raw value unless the root receives `items`,
every migrated trigger renders its label explicitly, following the
`DashboardFilterSelect` pattern. `native-select` remains installed library
surface under decision 2; do not import it for new work.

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

## Third pass (2026-12-06)

- **Stepper:** the onboarding card list was replaced by a shared `Stepper`
  in `components/ui/stepper.tsx`, adapted from the uiarc registry component
  with Kavrix theme tokens and `motion` (the only new runtime dependency).
  Position (`aria-current`) and outcome status stay separate, so an invalid
  or in-progress step is never shown as finished. `OnboardingStepper` is a
  thin adapter; new steppers must reuse the shared component.
- **Scrollbars:** `index.css` themes native overflow scrollbars (rounded
  token-colored thumb, transparent track, no arrow buttons) for WebView2 and
  provides the Firefox `scrollbar-color` fallback; the Base UI `ScrollArea`
  thumb now uses the same muted-foreground treatment.
- **Workspace mode swap (superseded, see sixth pass):** Credentials/Projects
  switches once ran through the View Transitions API with a directional
  slide. That mechanism, the staged overlay, and the dot-matrix atmosphere
  were removed together; the switch is now an immediate commit plus one
  short panel fade (`features/workspace/mode-switch.tsx`).

## Fourth pass (2026-12-06): dashboards

Implemented in `desktop/frontend/src/features/dashboard/` over the shared Rust
analytics service (`src/modules/activity/analytics.rs`) exposed as two typed
IPC commands. `Recharts` (through the existing `components/ui/chart`) is now
imported by dashboard charts only; there is still one charting library.

Shared dashboard inventory (implemented):

- `DashboardHeader` - title, purpose, vault context, real last-updated time,
  refresh, and the filter row.
- `DashboardFilters` - `DashboardRangeFilter` (Today/24h/7d/30d/90d/Custom),
  `DashboardFilterSelect`, `RANGE_PRESETS`, `rangeRequest`, and
  `useDashboardRange`.
- `MetricSummary` - one definition list of recorded counts with unit hints,
  not a card wall.
- `ChartFrame` - one panel shell with title, description, actions, footer,
  and explicit empty handling.
- `TimeSeriesChart`, `Sparkline`, `DistributionChart`, `CategoryBreakdown`,
  `ActivityHeatmap`, `ForecastChart`, `StackedOutcomeChart`, `DonutChart` -
  analytics visualizations driven by returned records. Dashboard screens choose
  the narrowest truthful representation; duplicate encodings of the same rows
  are not rendered.
- `RecentActivity` - `CredentialActivityTable` and `ExecutionTable`.
- `EmptyAnalytics` - explicit empty state with a reason.
- `useAnalyticsResource` - the single load/reload/error resource hook.
- `chart-config.ts` - `SEMANTIC_COLORS`, `OUTCOME_COLORS`,
  `OPERATION_COLORS`, `chartConfig`, `AXIS_PROPS`, `GRID_PROPS`.
- `format.ts` - `formatCount`, `formatDay`, `formatDuration`,
  `formatTimestamp`, `percentChange` (null when there is no comparison).

Transition components (historical; superseded by the sixth pass below):

- `WorkspaceTransitionOverlay` was a decorative, `aria-hidden` staged wipe
  (disengagement, scan, reconstruction, complete). Removed.
- `WorkspaceTransitionControl` and `useWorkspaceTransition` choreographed
  the commit behind timers. Removed: every switch now commits immediately,
  so there is no preference to choreograph and no timer to clear.

TUI (implemented in `src/presentation/tui/`):

- `dashboard.rs` - dashboard presentation state, key handling, error
  projection, and the scroll model. Aggregation stays in `UsageService`.
- `screens/dashboard.rs` - Credentials and Projects dashboard rendering:
  metrics, text sparklines/bars, distribution, rankings, findings, heatmap,
  recent tables, active executions with explicit stale labels, and forecast
  gating.
- `transition.rs` - bounded 160 ms wipe with a leading scanline, driven from the
  existing poll timeout and disabled by reduced motion or no-color.
- Both dashboards reuse `Theme`, `pane_block`, and the status/hint helpers;
  they never hardcode colors, draw a fake chart, or add a blocking overlay.

## Fifth pass (2026-12-07): premium onboarding

Implemented in `desktop/frontend/src/features/onboarding/`:

- `screens/OnboardingScreen.tsx` - two-column setup shell (stepper rail plus
  content column), scrolling root, one page heading, a 200 ms step transition,
  and the shared footer. Steps are no longer wrapped in a Card.
- `screens/onboarding-copy.ts` - the only long-form step headings and
  summaries; stepper labels stay short so one title never repeats three times.
- `components/OnboardingStepHeader.tsx` - step number as secondary metadata,
  one `text-3xl` heading, and a 14px summary.
- `components/OnboardingHeader.tsx` - compact action row (theme, help, and a
  connection indicator only when the engine is not available). Branding and
  window controls stay in `AppTitleBar`.
- `components/OnboardingFooter.tsx` - Back and the step counter on the left,
  one stable-width primary action on the right, contextual labels, and the
  preliminary-check note above them.
- `components/VaultIllustration.tsx` and `vault-illustration.module.css` -
  monochrome SVG vault geometry with one slow scan line that stops under
  reduced motion.
- `components/OnboardingStepper.tsx` - reuses the shared `Stepper`; vertical
  on desktop and descriptions limited to the active step.
- `KavrixMark` (`src/components/kavrix-mark.tsx`) - the supplied shield-vault
  PNG painted as a mask over `currentColor`, so one asset is dark on light and
  white on dark.
- Steps (`WelcomeStep`, `StorageStep`, `SecurityStep`, `VaultStep`,
  `RecoveryStep`, `ReviewStep`, `CompletionStep`) - section headings instead
  of duplicated page titles, inline validation, and verified completion
  destinations. Completion offers Credentials or Projects, and the chosen
  mode is applied to the workspace after unlock.

Enforcement: no fabricated progress, no green/neon/Matrix styling, and no
second animation library. The scan is CSS-only and reduced-motion aware.

## Sixth pass (2026-12-07): Dot Matrix completion

- **Appearance pipeline:** `features/appearance/config.ts` performs explicit
  versioned migration (unversioned v0 records migrate forward; records from a
  newer app version keep validated fields and fall back per field).
  `index.html` applies theme, preset, accent, font, size, density, and motion
  attributes before first paint. A contrast regression test reads
  `index.css` and checks text, status, and accent pairs against WCAG AA in
  both appearances.
- **Presets:** `data-preset` now changes display emphasis, radius, and
  dot-matrix geometry through `--matrix-*` tokens; Minimal resolves display
  type to the interface face, Terminal to the technical face with square
  corners. Presets never change layout or semantics.
- **Density:** `--density-control` and `--density-form-gap` joined the
  row/nav/pad tokens; inputs, default select triggers, textareas, field
  groups, and table rows consume them. Measured in the
  running preview: nav 28/32/40px, input 28/32/36px, data row 49/57/65px.
- **Matrix primitives used with real data:** `HealthMatrix` on the
  credentials dashboard (engine health findings plus healthy credentials) and
  Security (owner-key inspection checks); `PixelHistogram` for normalized
  activity density; `SegmentedProgress` for delivered/authorized execution
  variables; `LockMatrix` for the unlock mark. `OutcomeStrip` and
  `DotGridLoader` remain the shared activity/loading primitives.
- **SecurityStatus:** one shared component maps allowed/denied/warning/error/
  locked/expired/active to icon + text + semantic token, used by the
  Appearance preview and Security.
- **Accessibility fixes:** labeled the three font selects; added roles where
  `aria-label` was previously invalid (preview region, preview navigation,
  matrix number); removed opacity from tag counts; corrected unselected tab
  contrast; removed the destructive badge tint that failed AA; made
  scrollable table containers keyboard focusable; changed chart axis ink from
  border to muted foreground; fixed a nested metric definition list.
- **Responsive/layout fixes:** dashboard metrics use 3 columns until `xl`;
  the donut panel stacks below its legend when its container is narrow
  (`@container`); workspace gutters standardized to 20px mobile / 24px
  desktop; the typography preview wraps with real line height; size and
  density button groups wrap at large type.
- **Verification:** frontend typecheck, lint (0 errors), and tests pass; axe
  audits report 0 violations on Appearance, Credentials dashboard, All
  Credentials, Secure Notes, Security, Settings, Usage, and Projects dashboard
  in Carbon, with Appearance and the Credentials dashboard rechecked at 0
  violations in Paper. Remaining incomplete contrast items are SVG/oklch cases
  axe cannot compute; axis tick ink was measured at #A3A3A3 on #090909
  (7.89:1).
- **Follow-up polish:** collapsed sidebar labels use screen-reader-only text
  instead of `display:none` (navigation keeps its accessible names), the
  folders/tags list is hidden in icon mode, select/menu/sidebar items gained
  explicit mouse-hover states, and the Usage filter row aligns controls on
  their top edge so the environment hint cannot shift them. The collapse
  control now lives in the sidebar header: the icon rail shows it in the top
  slot and yields the vault switcher until expanded, and the content header no
  longer duplicates the toggle. The sidebar footer stacks Lock vault on its
  own full-width row, and the workspace transition preference control was
  retired: Appearance → Motion and the OS reduced-motion preference are the
  single motion authority. Collapsed navigation audits at 0 axe violations.
- **Mode-switch atmosphere (removed in the sixth pass):** the full-window
  dot-matrix overlay that mounted during a Credentials/Projects switch was
  decorative only and made the most frequent navigation in the app feel
  heavy. It, its SVG component, and its linger timer were deleted along
  with the staged wipe/scanline overlay and the directional View
  Transition slide. No security action depended on any of them.
- **Command palette:** the shell exposes a real Ctrl/Cmd+K palette for actual
  navigation, project creation, and vault locking. `CommandDialog` now owns
  the required `cmdk` context internally; palette entries are not decorative.
- **Primary activity visualization:** both analytics dashboards use the shared
  `SegmentedActivityChart` for real returned buckets. It uses flexible segmented
  dot columns, exposes exact bucket values in tooltips, has an accessible
  aggregate summary, and inserts no interpolated or synthetic activity.
- **Activity calendar:** the shared heatmap now densifies sparse response cells
  only inside the authoritative returned analytics range, so zero-activity days
  are visible without inventing activity. It uses a seven-column UTC calendar of
  compact segmented cells rather than nearly invisible opacity swatches; exact
  per-day counts remain available through accessible names and tooltips.

- **Sparse-analytics handling:** trend charts require activity in at least two
  returned buckets; distributions require at least two non-zero categories;
  outcome, scope, duration, and forecast panels render only when they provide a
  real comparison or pass their service gate. Sparse periods explain the limit
  once and leave exact rows to the recent-activity tables. Operation breakdowns
  are compact category totals rather than a second chart duplicating the
  activity series.

## Seventh pass (2026-12-07): state and metadata consolidation

- **Status/outcome badges:** recorded credential outcomes, execution statuses,
  per-credential usage outcomes, and execution-timeline outcomes now use the
  shared `Badge` primitive. The execution-status mapping moved to
  `src/lib/execution-status.ts` and gained a restrained recorded-outcome
  mapping; unknown outcomes stay outline and only explicit failure vocabulary is
  destructive. No new status vocabulary is invented in presentation.
- **Metric summary:** `MetricSummary` moved from dashboard-local shared code to
  `components/layout/metric-summary.tsx`. It supports 2/3/4/6-column layouts
  and a compact technical-value treatment for timestamps, letting Usage reuse
  the same Dot Matrix metric treatment as the analytics dashboards without
  copying its stat grid.
- **Metadata lists:** credential details, project details, execution detail,
  duration/forecast summaries, and onboarding completion metadata now reuse
  `DetailList`/`DetailItem`; `DetailList` supports a four-column layout where
  four recorded values are genuinely parallel. The horizontal review rows in
  execution confirmation and onboarding review intentionally remain compact
  confirmation rows rather than technical metadata.

## Sixth pass: mode-switch animation redo

- **One mechanism, immediate commit:** every Credentials/Projects switch
  commits at once (`use-vault-mode.ts` is plain state again). The staged
  wipe/scanline overlay, the full-window dot-matrix atmosphere, and the
  directional View Transitions slide were all removed; they stacked four
  animations on the most frequent navigation in the app and hid the commit
  behind timers.
- **The fresh animation:** pointer switches play a single 150ms opacity
  fade on the incoming panel (`ModeSwitchPanel` in
  `features/workspace/mode-switch.tsx`, keyed by mode in `App.tsx`, tokens
  `--motion-fast`/`--ease-enter`). A second switch mid-fade remounts and
  replays cleanly; nothing can be dropped or stuck.
- **Keyboard gets no animation:** arrow/Home/End switches skip the fade so
  focus and content land together. Reduced/off motion removes the fade via
  the `data-motion` kill rules and the OS reduced-motion media query.
- **Empty and loading states:** credential details, secure-note detail and
  hidden content, template selection/filtered-empty, storage profile/vault
  empty states, and template preview selection use `Empty`. Template
  filtered-empty includes a real Clear search action. The Settings lazy
  fallback uses `Spinner` rather than plain loading text.
- **Operation errors:** form-level backend/mutation failures in credential,
  note, organization, project, import, compare, variable, run, and execution
  flows use destructive `Alert` consistently. Field-local validation messages
  and deliberate destructive-warning prose remain inline rather than becoming
  nested alert boxes.
- **Single-choice controls:** Appearance font size, density, and motion use
  the installed single-select `ToggleGroup`. Theme/accent swatches remain
  semantic custom buttons because their visual preview is the control itself;
  they already expose pressed state, hover, and focus.
- **Preview fixture correction:** the development-only IPC mock now returns
  the complete execution-detail shape (`runnerProcessId` and typed timeline
  events), so the detail sheet can be exercised honestly in `preview.html`.
  This is mock evidence only, not production Tauri evidence.

## Input selection consolidation (2026-12-10)

- **Entity identity pickers:** `ColorPicker`, `IconPicker`, `IconColorPicker`,
  and `EntityAppearancePreview` are the single system-wide implementations
  for project/folder/tag appearance. `EntityAppearanceEditor` remains only a
  compatibility wrapper over `IconColorPicker`; feature code must not create
  private palettes, icon catalogs, or free-text icon/color fields.
- **Path input:** `components/ui/path-input.tsx` is the shared assisted path
  field used where native file/directory selection is appropriate. Manual
  entry remains available, but picker invocation is injected by the feature
  shell so the control stays presentation-only.
- **Color safety:** tag badges/chips and picker swatches sanitize stored
  legacy color strings through the shared palette helpers before using them
  in CSS custom properties. Unsafe legacy text is preserved in the vault but
  rendered through safe fallbacks.
