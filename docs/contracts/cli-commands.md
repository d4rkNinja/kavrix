# CLI command contract

## Authority

The exact legacy executable surface is `docs/migration/command-inventory.md`. The compatibility/adaptation matrix is `docs/migration/command-compatibility.md`. This document defines target CLI architecture and the proposed simplified surface.

## Parsing contract

- One centralized clap parser in `src/cli/`.
- One executable route catalog in `src/commands/mod.rs`.
- Every executable leaf has a dedicated folder matching its route.
- No aliases unless an explicit compatibility decision adds them.
- Hidden legacy routes remain deliberate.
- Bare interactive invocation enters onboarding/TUI when implemented; bare non-interactive invocation renders help without waiting.

## Proposed simplified beginner surface

```bash
kavrix init
kavrix status
kavrix add <name>
kavrix list
kavrix get <credential>
kavrix edit <credential>
kavrix remove <credential>
kavrix vault create|list|use|lock|unlock
kavrix folder create|list
kavrix credential create|show|edit|history
kavrix policy create|check|explain
kavrix grant create|revoke
kavrix run -- <argv...>
kavrix agent run|exec
kavrix session enable|revoke
kavrix activity
kavrix backup create|restore
kavrix import env
kavrix export
kavrix doctor
kavrix tui
kavrix desktop
```

These are proposals, not implemented contracts. Each must map to a legacy-compatible operation or be recorded as a deliberate enhancement. Advanced legacy namespaces remain available.

## Input/output contract

- Secrets never appear in argv.
- Stdin frames are strict UTF-8 lines, CR/LF normalized, at most 7 frames and 1 MiB/frame, in command-specific order.
- JSON success output is compact, redacted, one document per stdout line.
- Human output is control-sanitized and non-ANSI in non-interactive mode.
- Confirmation strings and destructive input are byte-exact where compatibility requires.

## Exit contract

Stable CLI exit codes are owned by `docs/contracts/error-codes.md`. Usage errors exit 2. Semantic failures use documented stable codes. Child execution propagates child exits/signals exactly as documented.
