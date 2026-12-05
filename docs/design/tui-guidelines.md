# TUI guidelines

Stack: Ratatui + Crossterm over the shared Rust services. The TUI calls
`ProjectService`, `EnvironmentService`, `UsageService`, and `ExecutionService`
directly; it never spawns the CLI and never opens local HTTP.

## Structure

- Mode bar at the top: `[ Credentials ] [ Projects ]` plus a shared Usage
  indicator. Keys `1/2/3` switch; the active segment is marked with `>`.
- Main region: list pane + detail pane, or a single table when detail is
  contextual. One border level only.
- Status line above the hints: errors in `danger` with `!`, success neutral.
- Hint line: real keys only, context-specific, e.g. `Enter open  a add  / filter  ? help`.
- Dialogs are centered overlays with a title, fields, and explicit
  `Enter submit  Esc cancel`; multiline input uses a dedicated editor dialog.

## Keyboard model

- `j/k` or arrows move, `g/G` first/last, `Tab`/`Shift-Tab` cycle focus,
  `Enter` activate, `Esc` close/back, `/` filter, `?` help, `q` quit/back.
- Never overload a key with two meanings in the same context.
- Destructive actions require an explicit confirmation dialog naming the
  entity; `y` confirms only inside that dialog, never globally.
- Mode switching is presentation-only and must refuse to discard unsaved
  editor content; it never changes vault, profile, or authorization state.

## Rendering

- Minimum 80x24; degrade by hiding the detail pane, never by truncating keys.
- Measure all text with `unicode-width`; support CJK/emoji-width content from
  user data without breaking alignment.
- ASCII mode (`--ascii`): borders and markers fall back to `+ - |` and text.
- No-color mode: every state remains distinguishable through markers and words.
- Clear all dialogs/overlays on resize and mode switch; no stale frames.
- Redraw only on state change or input; avoid per-frame allocation in hot paths.

## Secret handling

- Values are masked by default; reveal is explicit and cleared on navigation,
  mode switch, dialog close, and resize.
- Never render a secret in a hint, title, log, or error message.
- Staged `.env`/variable buffers are dropped on workspace switch.

## Empty, error, loading

- Empty: one line explaining what would appear plus the create key.
- Error: cause + what remains possible (`r retry`, `Esc back`).
- Loading: a single status line; never a fabricated placeholder row.
