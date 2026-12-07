---
name: tui-development
description: Implement Ratatui interfaces over shared application services.
---

# Tui Development skill

## Purpose

Implement Ratatui interfaces over shared application services.

## Activation conditions

Use for Ratatui screens, components, input handling, terminal lifecycle, themes, accessibility, command palette, and TUI integration after the TUI dependency/architecture decision is active.

## Required inputs

Application operation IDs, feature specification, UX flow, terminal constraints, security requirements, and legacy Ink behavior worth preserving.

## Required documentation

Read these before acting:

1. `AGENTS.md`
2. `rules/00-source-of-truth.md`
3. Numbered rules in `rules/` relevant to the task
4. Relevant feature specifications in `docs/features/`
5. Relevant contracts in `docs/contracts/`
6. Relevant migration, security, architecture, and ADR documents

Do not treat this skill as permission to skip the feature-specific source documents.

## Step-by-step workflow

1. Read TUI rules, interface parity, feature specification, operation contracts, and legacy TUI behavior evidence.
2. Design screen and component structure so TUI state is presentation-only and persistent business state remains in authoritative storage.
3. Implement centralized input/navigation, reusable components, loading/error/empty states, resize behavior, command palette, contextual help, and keyboard accessibility.
4. Use masked input, explicit reveal/copy confirmation, control sanitization, lock timeout handling, no-color/ASCII/reduced-motion modes, and best-effort terminal restoration.
5. Invoke shared application services through typed requests; do not implement credential, policy, authorization, storage, migration, or cryptographic rules in screen handlers.
6. Handle stale data and concurrent external modification through fresh reads/revisions and typed conflict states.
7. Add presentation-state tests, interaction tests, sanitization tests, and terminal restoration/degraded-terminal evidence where applicable.
8. Update interface parity and document interaction differences from CLI/desktop.

## Architectural rules

Respect the single-package modular monolith, command-per-folder CLI architecture, one-service-per-operation rule, security invariants, evidence-bound status model, and documentation-driven workflow. Do not create empty modules, placeholders, duplicate business services, fake security behavior, or mock-success implementations.

## Validation commands

Use the narrowest relevant checks while iterating. Before completion, run every repository gate applicable to the changed surface:

```sh
cargo fmt --all -- --check
cargo check --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
python3 -B scripts/check-module-boundaries.py
python3 -B scripts/check-docs.py
```



## Required outputs

TUI implementation, interaction evidence, parity updates, security behavior notes, and explicit terminal/platform limitations.

## UI standards

Follow `docs/design/tui-guidelines.md` and
`docs/engineering/ui-anti-slop-rules.md` (AS-001..AS-020): use the
centralized `Theme` vocabulary (never literal colors per screen), one border
level, one status line and one hint line, ASCII/no-color fallbacks,
`unicode-width`-aware layout, 80x24 minimum, color never as the only channel,
and no placeholder keys or fabricated data. Secrets stay masked by default
and are cleared on navigation, mode switch, and resize.

Permanent TUI anti-slop rules:

1. One navigation row, one status row, one key-hint row. Do not add a second
   mode bar or a contextual shortcut row that repeats the navigation.
2. Key hints, help text, and navigation labels come from the shared
   `keymap` descriptors that also route the keys; never hardcode a key
   spelling that the router does not handle.
3. Every destination stays reachable at 80x24. Narrow labels may shorten,
   but a destination is never silently dropped; verify with rendered
   `TestBackend` buffers, not only by reading the layout code.
4. The help overlay scrolls and pins its close hint. A key that opens a
   surface must not be shadowed in a way that makes its advertised return
   key do nothing.
5. Selection uses the theme glyph vocabulary; ranking and bullet lists do
   not reuse the selection marker.
6. No decorative full-width rules, repeated pane key hints, or hardcoded
   pane titles beside `pane_block`.
7. Technical cryptographic detail, identifiers, and raw metadata sit behind
   an explicit disclosure; the first screen states operational status and
   next actions.
8. Empty and error states are honest and name the remedy (`Press R to
   retry.`); never render a zero or a success marker for data that did not
   load.

## Failure handling

If required evidence, authority, platform access, or a dependency is missing, mark the task blocked and report exactly what is missing. Do not weaken tests, validation, cryptographic parameters, permissions, schemas, resource bounds, authorization, or assertions merely to pass a gate.

## Completion criteria

The work is complete only when required outputs exist, validation evidence is recorded with its limits, documentation/status/matrix updates are complete, and a handoff using `.factory/handoffs/task-handoff.md` can be produced.
