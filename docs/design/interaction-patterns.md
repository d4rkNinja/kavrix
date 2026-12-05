# Interaction patterns

These patterns apply to both surfaces unless stated otherwise.

## Workspace modes

- Credentials and Projects are peer modes of one vault; switching is
  presentation-only and must preserve each side's selection and filters.
- Switching drops revealed secrets, open dialogs, staged import buffers, and
  pending editors; a dirty editor blocks the switch with an explanation.
- Usage is a shared view with a return target, not a third vault mode.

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
