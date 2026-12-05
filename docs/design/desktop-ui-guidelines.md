# Desktop UI guidelines

Stack: React 19, Tailwind v4, shadcn/ui (base-nova), Base UI primitives,
Lucide icons, Geist font, Recharts only for real data. All data access goes
through typed IPC services; the desktop never shells out to the CLI.

## Shell and navigation

- One sidebar for vault-level navigation (Credentials, Notes, Projects,
  Usage, Security, Storage), one content area, optional details pane.
- The vault mode switcher is the only top-level Credentials/Projects control;
  do not duplicate it in the sidebar.
- Usage is a shared view reachable from both modes; it must not appear twice.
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
