# Rule 05 — Command rules

## Centralized parsing and dispatch

- `src/cli/` owns process argv, clap parsing, route extraction, error rendering, and exit mapping.
- `src/commands/mod.rs` owns the executable route catalog.
- Every executable leaf route owns a folder matching the route.
- Non-executing help groups do not receive fake leaf implementations.
- Hidden legacy routes remain deliberate compatibility decisions, not accidental omissions.

## Compatibility-first CLI design

The pinned legacy surface is documented in `docs/migration/command-inventory.md`. Preserve stable legacy commands as compatible adapters wherever practical. Simplified beginner commands may be added only when they delegate to the same application operation and are recorded in `docs/contracts/cli-commands.md` and `docs/migration/command-compatibility.md`.

Aliases are not duplicated business logic. The legacy binary has zero aliases; introducing any alias is a compatibility-surface decision requiring explicit review.

## Command handler limits

A command handler may parse interface representation, collect approved input, map typed requests, invoke a service, format output, and return exit semantics. It must not implement persistence, cryptography, authorization, validation owned by the domain, credential lifecycle, grant consumption, audit policy, or process execution.

## Secret arguments

Secrets are never ordinary positional arguments, option values, environment variables, profile fields, shell completions, or examples. Use masked prompts, protected key files, native keychains, or exact stdin-frame contracts.

## Output and exit behavior

- Usage errors exit 2.
- Stable semantic exit codes are defined in `docs/contracts/error-codes.md`.
- JSON errors use the documented envelope exactly once.
- Non-interactive output must not emit ANSI.
- Unknown command behavior is a compatibility target and any current scaffold divergence must be documented rather than silently accepted.

## Bare invocation and interfaces

- Bare `kavrix` on an interactive terminal should enter onboarding or TUI once implemented.
- Non-interactive bare invocation must render help or a machine-safe result without waiting for input.
- `kavrix desktop`, when approved and implemented, must enter GUI mode without starting a terminal interface.
- Non-interactive invocations must never accidentally open a desktop window or block on inaccessible prompts.
