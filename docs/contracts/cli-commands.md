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
```

The desktop application is not a CLI route under ADR 0010; it is the separate synchronized `kavrix-desktop` executable shipped beside `kavrix` in native desktop packages.

These are proposals, not implemented contracts. Each must map to a legacy-compatible operation or be recorded as a deliberate enhancement. Advanced legacy namespaces remain available.

Current implementation note (2026-12-04): the credential-surface subset of this proposal is now implemented — `kavrix add|get|ls|list|edit|remove|rm|mv|has|view`, `kavrix credential create|list|show|edit|rename|duplicate|remove` plus `credential field add|list|get|edit|remove`, `kavrix template list|show|validate` with typed-unsupported `create|edit|duplicate|remove`, hidden `kavrix vault list|status`, and structured `item`/`field` adapters all dispatch to `CredentialService` via the stdin-frame contract. `kavrix init`, `frames`, and `tui` are implemented; the former `desktop` route is intentionally absent under ADR 0010 because desktop startup belongs to the separate windowed `kavrix-desktop` executable. The Feature 04/05 organization subset is implemented over the shared services: `folder create|list|tree|show|rename|edit|move|remove`, `tag create|list|show|rename|edit|assign|unassign|merge|remove`, `note create|list|show|edit|rename|pin|unpin|remove` (legacy-shaped `note add` stays fail-closed), `credential move`, organization-aware `credential list` filters (`--folder`/`--include-descendants`/`--unfiled`/`--tag`/`--match-any`/`--without-tags`), and `migrate preview|apply`. The public `auth status|verify|change-passphrase|recover` lifecycle routes are implemented over `KeyService`; hidden compatibility `key status|verify|change-passphrase|rewrap|copy|share`, `db key create`, and `recovery use` delegate to the same service where documented. Hidden `destroy` is implemented for authenticated file-backed entire-database destruction only. `security crypto|status|inspect|verify|integrity` are implemented. `policy`, `grant`, `run`, `agent`, `session`, `activity`, `backup`, `import`, `export`, `doctor`, `status`, `context`, `service`, most `db` routes, standalone recovery-kit maintenance, `generate`, `stats`, and credential history/snapshot/generate-into routes still delegate to the fail-closed `UNIMPLEMENTED` path. Evidence for the organization routes is compile/unit-level plus manual migration smoke; no black-box route coverage, interactive PTY, or cross-interface parity evidence exists yet.

## Input/output contract

- Secrets never appear in argv.
- Stdin frames are strict UTF-8 lines, CR/LF normalized, at most 7 frames and 1 MiB/frame, in command-specific order.
- JSON success output is compact, redacted, one document per stdout line.
- Human output is control-sanitized and non-ANSI in non-interactive mode.
- Confirmation strings and destructive input are byte-exact where compatibility requires.

## Exit contract

Stable CLI exit codes are owned by `docs/contracts/error-codes.md`. Usage errors exit 2. Semantic failures use documented stable codes. Child execution propagates child exits/signals exactly as documented.

## Project/environment/usage implementation note (2026-12-04)

The typed managed project-environment subset now implements `project init/create/list/show/edit/rename/remove/duplicate/default-environment`, `env create/list/show/edit/rename/remove/clone/compare/validate`, `env import preview/apply`, `env variable add/update/remove/list`, `usage list/stats/show`, and typed `run --project ... --environment ... -- <executable> [args...]`. These routes use the protected stdin-frame contract: passphrase first, optional MongoDB URI second when configured, then command-specific protected value frames. JSON projections omit direct secret values. Legacy policy/grant/agent flags on `run` fail closed until those services exist.
