# TUI architecture

The TUI target uses Ratatui plus a suitable cross-platform terminal interaction library. It replaces the legacy Ink implementation architecturally while preserving evaluated user-visible behavior where practical.

## Structure

```text
presentation/tui/
├── app/              # event loop and screen ownership
├── screens/          # vaults, credentials, policies, grants, agents, activity, settings
├── components/       # reusable lists/forms/dialogs/palette/help
├── input/            # centralized key/mouse/input mapping
├── state/            # presentation state only
├── theme/            # themes, reduced motion, no-color/ascii
└── terminal/         # setup, resize, restore, sanitization
```

Screens invoke application services. They never implement credential/policy/storage/crypto/authorization rules.

## Behavioral requirements

Masked input, explicit reveal/copy confirmation, idle/absolute lock behavior, loading/error/empty states, resize handling, keyboard navigation, command palette, contextual help, theme support, reduced-motion, no-color/ASCII modes, control sanitization, and best-effort terminal restoration.

## State consistency

Persistent business state remains in storage. TUI caches are presentation caches with freshness/revision checks and invalidation. Concurrent CLI/desktop modification must be detected rather than assumed impossible.
