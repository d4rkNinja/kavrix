# KAVRIX dual dashboards, usage analytics, and workspace transition

Status: **implemented on `main-rust`, uncommitted, not pushed**. Desktop and Ratatui dashboards, shared analytics, IPC, documentation, and the workspace/terminal transitions are delivered; the gate results and remaining limitations are recorded below.

## Governing request

KAVRIX dual workspace dashboards, advanced usage analytics, and a cinematic mode transition. Constraints carried through the work:

- Real persisted data only. No mock statistics, fabricated growth, hardcoded activity, or security score.
- One shared analytics service in Rust for both dashboards and both interfaces.
- Vault selector and mode switcher stay accessible; switching returns to the previous destination or that mode's dashboard.
- No second charting library, no WebGL, no secret-bearing overlay or duplicated DOM.
- Thresholds are monitoring preferences, never authorization.
- Existing workspace restructuring must not be undone.

## Delivered

### Shared Rust analytics service

- `src/modules/activity/analytics.rs` (new, registered in `src/modules/activity/mod.rs`):
  - `AnalyticsRequest` (since/until/bucket/project/environment/agent/forecast metric/threshold), `AnalyticsRange`, `Window::resolve_window` (default 7 days, max 90 days, hourly capped at 7 days, bucket default `day` over 2 days), canonical millisecond parsing, `now_millis()`.
  - `build_series` with per-bucket events, executions, deliveries, denied, duration, references, reveals, copies; totals; previous equal-length window only when it has data; average, peak, peak start.
  - `credentials_dashboard`: overview, series, operation distribution, top-20 ranking, metadata-only health findings (expired, expiring, rotation due/soon, missing required field, never referenced, unused in period), daily heatmap, recent activity, retention.
  - `projects_dashboard`: outcome counts (completed, failed, denied, cancelled, timed out, interrupted, terminated, active, other), project rows, environment rows keyed by `project_id::environment_id` with a `missing` flag, agent rows with `recorded`/`unknown` source only, duration statistics (median, average, p95, longest, fixed buckets), active managed executions with age and a one-hour stale flag, project attention findings, recent executions, retention.
  - `UsageForecast`: enabled only with at least five observed events and at least 25% of the period elapsed; disabled for a completed period; 80% likely range; threshold crossing distinguishes actual from projected.
- `src/modules/activity/service.rs`: `UsageService::credentials_dashboard` and `projects_dashboard`, both read-only over the authorized payload.

### Tauri IPC

- `src/infrastructure/ipc/project.rs`: bounded `AnalyticsTransport` (`deny_unknown_fields`) and commands `analytics_credentials_dashboard`, `analytics_projects_dashboard`.
- Registered in `src/infrastructure/ipc/tauri.rs` beside the existing usage trace command.

### Desktop frontend

- `desktop/frontend/src/features/dashboard/contracts.ts`: typed mirror of every Rust analytics output and `DashboardRequest`.
- `desktop/frontend/src/features/dashboard/service.ts`: strict field-by-field parsers (timestamp shape, bounds, required fields) and categorized failures.
- Shared components: `DashboardHeader`, `DashboardFilters` (Today, 24h, 7d, 30d, 90d, Custom; day/hour bucket selection), `MetricSummary` (definition list, not card soup), `Sparkline`, `TimeSeriesChart` (area/line/bar), `DistributionChart`, `DonutChart`, `StackedOutcomeChart`, `ActivityHeatmap`, `ForecastChart` (solid actual, dashed projection, now marker, threshold line), `ChartFrame`, `EmptyAnalytics`, `RecentActivity` tables, `useAnalyticsResource` (cancellation, last good data, explicit reload).
- `credentials/CredentialsDashboardScreen.tsx`: overview metrics, access activity with All/Reveal/Copy/Injection/Denied selector, operation donut, health findings, most-accessed ranking, calendar heatmap, recent activity, retention note.
- `projects/ProjectsDashboardScreen.tsx`: overview metrics, execution activity selector, stacked outcomes, optional forecast with metric selector and a persisted threshold, duration statistics, project/environment distributions, active executions with stale badges, project attention, agent usage, heatmap, recent executions opening the existing detail sheet.
- `projects/ProjectsInventory.tsx`: All Projects table from real project metadata.

### Desktop window chrome

- `desktop/tauri.conf.json`: the main window is undecorated (`decorations: false`), so the native caption bar is gone and the app owns its chrome.
- `desktop/frontend/src/components/app-title-bar.tsx` (new): themed title bar with the Kavrix identity, a drag region, and minimize/maximize-restore/close controls backed by the Tauri window API. It tracks the maximized state from resize events and is inert outside Tauri.
- `App.tsx`: the previous root component is now `AppContent`, wrapped by a full-height shell that renders the title bar above every phase (loading, onboarding, unlock, workspace).
- Layout adjustments so content sits below the bar: app-level `min-h-svh`/`h-svh` containers became `min-h-full`/`h-full`, and the sidebar container is positioned within the shell instead of the viewport.
- `build.rs` and `desktop/capabilities/default.json`: registered the two analytics commands (they were missing from the generated permission list, which would have denied the dashboards at runtime) and granted only the window permissions the title bar uses (minimize, toggle-maximize, is-maximized, close, start-dragging).

### Navigation and workspace transition

- `OrganizationSidebar`: Dashboard entry plus All Credentials, Secure Notes, Templates.
- `ProjectNavigation`: Dashboard and All Projects entries.
- `App.tsx`: per-mode landing destination (dashboard by default), per-mode management state, transition integration for mode switches and dirty-state confirmation, execution detail sheet, transition control in the sidebar footer.
- `features/workspace/workspace-transition.tsx`: `Cinematic | Minimal | Off` preference persisted at `kavrix.workspace.transition`, live OS reduced-motion respect, four stages (disengagement, scan, reconstruction, complete) over roughly 480 ms with a 900 ms safety net; overlapping requests commit immediately instead of being dropped; purely decorative overlay with no text, DOM copy, or captured pixels.

### Ratatui dashboards and terminal transition

Scope: `src/presentation/tui/` only. New `dashboard.rs`, `screens/dashboard.rs`, `transition.rs`; modified `mod.rs`, `state.rs`, `app.rs`, `screens/mod.rs`.

- `View::CredentialsDashboard` and `View::ProjectsDashboard`, opened with `7` (or the palette row) for the active workspace. Each workspace's nav row starts with its dashboard. `Tab`/`BackTab` toggles between dashboards; `Esc` returns to the owning workspace.
- All numbers come from `UsageService::credentials_dashboard` / `projects_dashboard` with the default analytics request. The TUI performs no aggregation.
- Locked and other errors render an explicit message with a retry affordance; empty histories render empty sections; stale active executions are labeled `STALE` with age and no running claim; forecast numbers appear only when the contract enables them, otherwise the contract's reason is shown.
- Scrolling with `j/k`, arrows, PageUp/PageDown, `g/G`; `R` reloads.
- Terminal transition: 160 ms right-to-left wipe with a leading scanline, integer easing, drawn only over an already-composed frame (no buffer copy or content snapshot), wall-clock based so it never blocks input or waits on data, and driven from the existing poll timeout so idle CPU returns to zero. Disabled by reduced motion (`KAVRIX_REDUCED_MOTION`) or no-color (`NO_COLOR`/`--no-color`).

## Security and data semantics

- Dashboards never receive decrypted credential values. The analytics contracts carry identifiers, names, counts, durations, statuses, and timestamps only. A Rust unit test serializes a project dashboard containing environment values and asserts the values are absent.
- Health findings read credential metadata only.
- Agent attribution uses recorded identity only; process names are never used to infer an agent. Unknown identity is labeled as unknown.
- Active executions come from recorded process lifecycle; stale `running` records are marked stale rather than presented as live.
- Forecast and thresholds are advisory. Thresholds do not authorize anything.
- **Prototype freeze trade-off:** Tauri 2.13 freezes `Object.prototype` in the webview by default for prototype-pollution hardening. That breaks multiple bundled libraries that assign `constructor`/`valueOf`/`toString` on prototype objects (decimal.js-light via Recharts, d3-color). A surgical shim for decimal.js-light was written and tested, but d3-color failed next, so `freezePrototype` is set to `false` in `desktop/tauri.conf.json`. This is a deliberate, documented reduction of one defense-in-depth measure, not an unnoticed default. The CSP remains strict and no remote content is loaded.
- Frontend authorization does not exist: the analytics commands read through the same authorized vault session as every other credential operation.

## Verification evidence

| Gate | Result |
| --- | --- |
| `cargo fmt --all` | passed |
| `cargo check --locked --all-targets` | passed |
| `cargo clippy --locked --all-targets -- -D warnings` | passed (pre-existing manifest warning only) |
| `cargo test --locked --lib activity::analytics` | 7 passed |
| `cargo test --locked --lib presentation::tui` | 128 passed (10 added) |
| `cargo build --locked --release --features custom-protocol` | passed (5m38s, then 5m59s and 7m03s after the window chrome changes) |
| `cargo test --locked` (full) | 335 passed, 70 failed, 1 ignored. All failures are Windows platform limitations in protected-filesystem/credential/onboarding integration tests, none in analytics or TUI code. |
| frontend `typecheck` | passed |
| frontend `test` | 255 passed across 30 files, then 256 across 31 files after the title bar test |
| frontend `lint` | 0 errors, 396 warnings (pre-existing) |
| frontend `build` | passed (pre-existing chunk-size warning) |

New frontend tests: strict dashboard transport parsing and malformed-response rejection, dashboard range mapping, Credentials Dashboard rendering from real fixtures and honest error rendering, and workspace transition reduced-motion/off/overlap/unmount behavior.

## Limitations and unverified items

- No GUI visual or responsive evidence: this environment has no automated webview control. Layouts are typechecked, unit-tested, and built, not visually inspected.
- Recharts logs a zero-size container warning in jsdom; real layout is not exercised by the DOM tests.
- Credential reveal/copy flows still do not append usage events, so the Reveal and Copy series are honestly empty until event recording is added.
- The repository Python scripts (`check-module-boundaries.py`, `check-docs.py`, `check-ui-anti-slop.py`) could not run here because no Python interpreter is installed. They are not waived.
- The full Rust suite is not green on Windows: 70 platform-gated integration tests fail because owner-only protected-filesystem enforcement is not implemented on this platform. They are unrelated to this work but remain unresolved.
- Plain `cargo build --locked --release` was not run after the custom-protocol build because it would overwrite the production binary with a dev-URL build.
- TUI dashboards use the default analytics window and have no in-TUI range/filter editor yet.
- The desktop UI was verified over the WebView2 debug protocol (React root rendered, title bar present, maximize control exercised), not by a human visual review. The empty-window regression it fixed was caused by Tauri's prototype freeze; the app now renders.

## Documentation

Updated under `docs/` only:

- `docs/engineering/ui-anti-slop-rules.md`: AS-029 through AS-041 (fake charts, hardcoded statistics, arbitrary chart colors, unnecessary pie charts, excessive metric cards, fabricated growth, misleading security scores, heavy animation dependencies, fake terminal messages, blocking/stuck animation, sensitive overlay/chart output, frontend-only authorization, duplicated analytics logic). Enforcement now cites AS-021..AS-041.
- `docs/design/desktop-ui-guidelines.md`: dashboard hierarchy, shared toolbar, date ranges, filters, metric selectors, forecast gating, staleness, attention findings, and the transition preference with reduced motion.
- `docs/design/interaction-patterns.md`: dashboard and workspace-transition interaction patterns for desktop and terminal.
- `docs/engineering/ui-component-consolidation.md`: fourth-pass inventory of the dashboard and transition components.
- `docs/engineering/validation-evidence.md`: dated dashboard analytics snapshot (7/7 Rust analytics tests) with full gates marked pending and visual verification marked none.

The docs pass ran before the TUI dashboards landed, so its snapshot recorded them as absent. After the TUI work completed, this handoff author corrected `ui-component-consolidation.md` (TUI dashboard/transition inventory) and appended a dated final verification snapshot to `validation-evidence.md` covering the TUI suite, the full Rust result, the release build, and the frontend gates.
