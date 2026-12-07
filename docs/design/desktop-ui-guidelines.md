# Desktop UI guidelines

Stack: React 19, Tailwind v4, shadcn/ui (base-nova), Base UI primitives,
Lucide icons, locally bundled display/interface/technical fonts (see
`typography.md`), Recharts only for real data. All data access goes
through typed IPC services; the desktop never shells out to the CLI.

## Shell and navigation

- One global sidebar and one content area. The sidebar owns vault identity
  (selector at the top), the credentials/projects workspace selector, the
  mode-aware navigation for the active mode, shared management destinations
  (Usage, Security, Settings), and the compact lock action in the footer.
- The workspace selector is a full-width segmented control near the top of
  the sidebar: Credentials or Projects, with Lucide icons and keyboard
  roving focus. It is the only top-level Credentials/Projects control; never
  repeat it in a toolbar or workspace.
- Switching mode swaps navigation, toolbar, search scope, and workspace
  content without re-initializing storage or crypto. Only the active panel is
  mounted, so revealed secrets and editor plaintext are dropped; a dirty
  editor is confirmed first.
- Credentials mode navigation covers All Credentials, Unfiled, Secure Notes,
  Templates, folders, and tags. Projects mode navigation lists projects with
  search and a create action. Shared management pages appear in both modes.
- Vault selection is a security boundary in the sidebar, not a filter. It
  locks the session and requires re-authentication against the chosen vault.
- Usage is a shared investigation view. A resource entry point may pre-filter
  it (for example a project's Project usage action), but the sidebar keeps one
  Usage destination and the active filter stays visible and clearable.
- Active location is indicated by background + text weight, not color alone.
- Breadcrumbs only when depth is real; no decorative breadcrumbs.

## Screens

- Every screen has: title, one-line purpose (only if not obvious), primary
  action, and a content region with explicit loading/empty/error states.
- Lists: toolbar (search/filter/sort), rows with a stable primary label and
  secondary metadata, row context menu, and multi-select only when bulk
  actions exist.
- Details: label/value pairs, revision and timestamps, and actions scoped to
  the entity. Sensitive values are masked with an explicit reveal.
- Settings: grouped fields, inline validation, save/cancel affordances that
  reflect dirty state.

## Dashboards

Credentials and Projects each have an analytical dashboard that is the
landing destination of its mode. Both read one Rust analytics service over the
encrypted vault's persisted usage and execution records and share the same
components. Nothing is sampled, hardcoded, or estimated except the explicitly
labelled forecast.

- Hierarchy, top to bottom: header (title, one-line purpose, vault context,
  real last-updated time, refresh, range and filters); one metric summary; the
  primary time series beside its distribution or outcome panel; secondary
  panels (forecast, duration, heatmap, ranking, health, recent activity); a
  retention note. No panel sits above the header.
- Toolbar: range presets Today, 24 hours, 7 days, 30 days, 90 days, Custom;
  Project, Environment, and Agent filters in Projects; refresh. A range or
  filter change refetches only. It never remounts the app, resets the session,
  or switches vault. An incomplete or inverted custom range keeps the previous
  data and explains the bound (start before end, 90 days or less).
- Last updated is the service's generated timestamp. Never the client clock.
- Metric selectors: one select per chart chooses which recorded metric is
  plotted (activity: all, reveal, copy, injection, denied; executions:
  executions, deliveries, duration, denied). The axis and the description name
  the metric and its unit.
- Charts render only from returned records and use one semantic color
  mapping. An empty series shows an explicit empty state, never invented
  points.
- Forecast is optional and gated by the service: it appears only with enough
  recorded activity and a meaningful elapsed fraction of the period, and
  states its reason when unavailable. Its interval is an estimate, clearly
  separated from measured values. The threshold is a device-local monitoring
  preference and never grants or denies access.
- Active executions list unfinished records with their age. A record older
  than the staleness window is flagged stale and raised as an attention
  finding. Stale is a display classification, not proof that the process is
  dead.
- Attention is a set of named findings (expiry, rotation, required fields,
  removed environment, missing credential reference, denied executions, stale
  records) with their evidence, never a synthesized score.
- Workspace transition: a Credentials/Projects switch plays a bounded,
  full-window Dot Matrix ASCII atmosphere over the app (sidebar included) and
  a short scan overlay. Appearance → Motion and the OS reduced-motion
  preference govern it; there is no separate transition preference. The
  atmosphere is decorative, contains no text or DOM copy, and the switch is
  committed independently of the animation.

## Forms

- Labels above inputs; required fields marked in words, not just asterisks.
- Validate on blur and on submit, never on every keystroke for expensive
  checks. Errors appear adjacent to the field and in a summary for long forms.
- Destructive or irreversible fields require typed confirmation or an
  explicit checkbox; never pre-check consent.
- Multi-step flows show progress, allow back, and preserve entered values.

## Tables

- Header row with sort affordances where sorting exists.
- Row actions live in a context menu plus one visible primary action.
- Empty state explains what would appear and offers the create action.
- Pagination is cursor-based when the engine returns cursors; never fake it.

## Dialogs and menus

- Dialog for short decisions and focused forms; sheet for details and
  long-running context; alert-dialog only for destructive confirmation.
- Dialog titles state the action; bodies state consequences; buttons use
  verbs ("Delete project"), not "OK".
- Context menus mirror the same actions as toolbars and must be disabled
  with a reason when an action is unavailable.

## Feedback

- Toasts for completed background-ish actions; inline alerts for persistent
  errors; status text for long operations with a spinner.
- Never claim success before the typed service response confirms it.
- Never show a fabricated count, timestamp, security status, or credential.

## Accessibility

- Keyboard reachable, visible `focus-visible` rings, logical tab order.
- `aria-label` on icon-only controls; `aria-describedby` for hints/errors.
- Contrast AA minimum in both light and dark themes.
- Respect reduced motion and never trap focus outside modal semantics.
