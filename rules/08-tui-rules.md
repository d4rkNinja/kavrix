# Rule 08 — TUI rules

## Architecture

The TUI uses Ratatui and shared application services. It is an interface adapter, not a second business engine. TUI state is presentation state, never independent persistent business state.

## Required interaction properties

- Screen-specific modules and reusable components.
- Centralized input handling and navigation.
- Command palette and contextual help.
- Keyboard shortcuts and accessible fallbacks.
- Secure masked input.
- Explicit reveal confirmation with visible risk context.
- Session timeout/idle lock handling.
- Loading, empty, error, and degraded-terminal states.
- Terminal resize support.
- Theme support, reduced-motion support, no-color and ASCII modes.
- Best-effort terminal-state restoration even on errors or signals.

## Security behavior

- Secrets are masked by default.
- Reveal/copy are explicit authorized actions.
- Untrusted credential names, notes, labels, errors, and child output are control-sanitized.
- Locking wipes presentation-held secret material best effort; closing a screen alone is not a security boundary.
- External vault changes must be detected through fresh authoritative reads rather than assuming process-local state is current.

## Legacy UX compatibility

The legacy Ink TUI keybindings, theme identifiers, idle-lock timings, reduced-motion environment variables, screen-reader behavior, and command-palette expectations are user-visible compatibility evidence. Ratatui layout may change deliberately, but behavioral changes must be documented in `docs/migration/feature-parity.md`.
