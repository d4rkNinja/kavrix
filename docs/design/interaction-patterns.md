# Interaction patterns

These patterns apply to both surfaces unless stated otherwise.

## Workspace modes

- One vault is selected at a time. Credentials and Projects are peer
  workspaces of that vault; a segmented selector in the sidebar header
  switches between them.
- Switching is presentation-only: it preserves the authenticated session,
  vault data, and each side's selection and filters. It must not re-run
  storage or crypto initialization.
- Only the active workspace panel is mounted. Switching drops revealed
  secrets, open dialogs, staged import buffers, and pending editors; a dirty
  editor blocks the switch with an explanation.
- Each mode owns its navigation: credentials workspaces, folders, tags, notes,
  and templates in Credentials; projects and their environments in Projects.
  Shared management pages (Usage, Security, Settings) are reached from the
  same sidebar in both.
- Vault switching is not a mode switch and not a filter: it locks the
  session, zeroizes key material, and requires the master passphrase for the
  chosen vault.
- Usage is a shared view with a return target, not a third workspace mode.
  Project-scoped entry points pre-filter it without hiding the active filter.

## Dashboards

- Credentials and Projects each open on their dashboard. It is a destination
  in the mode navigation, not a third mode; switching mode keeps the
  authenticated session and each dashboard's own range and filters.
- One range control per dashboard (Today, 24 hours, 7 days, 30 days, 90 days,
  Custom) plus the filters that exist for that mode. Filters stay visible and
  clearable; an active restriction is never hidden.
- Changing range or filters refetches through the service. Previous data stays
  visible until the response arrives; an invalid range keeps the previous view
  and explains the bound instead of querying it.
- Loading shows skeletons, empty explains why there is nothing, and error
  shows the sanitized engine message with a retry. No fake rows and no
  placeholder numbers.
- A comparison or delta appears only when the previous window has records;
  otherwise the interface says there is no comparison data.
- Every dashboard is read-only. Drill-downs open the existing credential,
  project, or execution detail; they never mutate.
- Desktop: charts, tables, and the shared panels described in
  `desktop-ui-guidelines.md`.
- TUI: the same service presented as text. Metric lines, ranked tables, a
  terminal-sized time series made of theme glyphs, and the active execution
  tab. No hand-drawn chart, no literal color, no emoji. Narrow terminals stack
  the list above the detail.

## Workspace transition

- Switching workspace plays a short, full-window Dot Matrix ASCII atmosphere
  plus a scan overlay. There is no separate transition preference: the
  Appearance → Motion setting and the OS preference govern it.
- Reduced motion or motion off switches instantly.
- The transition commits the switch at its scan stage, independently of any
  data loading, and has a safety timeout. Input is never blocked, and a second
  request during a transition is committed rather than dropped.
- The overlay carries no text, no secret, and no copied DOM, and is hidden
  from assistive technology.
- A terminal transition is a brief status-line change (100-200 ms) with no
  overlay. It never prints fake system or "hacking" output and never blocks the
  next keypress.

## Destructive actions

- Always confirm with the exact entity name, the consequence, and the
  cancel-first focus. Removing a project/environment that has usage or
  execution history must explain the engine's refusal instead of pretending
  to succeed.
- Bulk actions summarize the count and list the first few names.

## Secret reveal and copy

- Masked by default. Reveal is per-field, time-limited by navigation, and
  never persisted. Copy uses the engine clipboard port and confirms without
  echoing the value.
- Never place a secret in a toast, title, URL, log, or error.

## Dirty state

- Editors track dirty state; closing prompts save/discard/cancel.
- Workspace switch and vault lock treat dirty state the same way.
- Autosave is not allowed for secret-bearing fields; explicit save only.

## Validation and errors

- Field-level errors inline; form-level summary for long forms; engine errors
  verbatim (sanitized) with a next step.
- Conflict errors show current vs expected revision and offer reload.
- Never retry a failed mutation silently.

## Loading and long operations

- Synchronous engine calls show a spinner/status line and disable duplicate
  submits. The TUI may block while a child process runs; it must state that
  and offer no fake cancel.
- Lists load with skeletons (desktop) or a status line (TUI); no fake rows.

## Empty and first-run states

- Explain the object, the benefit, and one primary action. No marketing copy,
  no illustrations required, no fabricated sample data.

## Keyboard and focus

- Desktop: every action reachable by keyboard, focus visible, Escape closes
  the topmost layer only.
- TUI: single focused pane, `Tab` cycles, overlays capture keys until closed.

## Confirmation language

- Buttons: verbs with object ("Remove environment").
- Body: what will happen, what will not, and whether it is reversible.
- No "Are you sure?" without stating what changes.
