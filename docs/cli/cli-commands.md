# Implemented credential CLI surface

The routes below are wired to the shared credential service. All other credential-area routes remain deferred (`context *`, `service *`, `note *`, `item history *`, `stats`).

- `kavrix add <name>` / `credential create` — create from a built-in template. Non-interactive input: `--value-stdin` (single required value), `--values-stdin` (JSON `{ "<key>": <value> }`), or `--definition-stdin` (JSON definition). Interactive TTY gives a guided flow. `--overwrite` updates the primary value of an existing single-value-template credential.
- `kavrix get <name>` / `credential show <name>` — masked details; `--reveal` prints the primary secret field plaintext (explicit confirmation).
- `kavrix ls [query]` / `list` / `credential list` — list summaries (`--limit`, `--include-removed`, `--json`).
- `kavrix rm <name>` / `remove` / `credential remove` — soft-remove; `--yes` confirms non-interactively.
- `kavrix mv <old> <new>` / `credential rename` — rename.
- `kavrix edit <name>` / `credential edit` — `--description`, `--expires-at`, `--rotate-days`, `--values-stdin` patch (`{"key": value | {"action":"clear"}}`).
- `credential duplicate <name> <new-name> --authorized`.
- `credential field add|list|get|edit|remove` — field operations; `get --reveal|--copy`.
- `template list|show|validate` — built-in registry reads; `template create|edit|duplicate|remove` return typed unsupported errors.
- `vault list|status` (hidden) — requires unlock.
- `has <name>` (hidden) — prints `true`/`false`, exit 0.
- `item *` and `field *` legacy structured routes map `--context/--service/--item` onto `CredentialReference::Structured`.

## Protected stdin-frame order

Frames are strict UTF-8 lines (CRLF normalized, at most 1 MiB each, at most 5 total):

1. `--passphrase-stdin` — vault passphrase.
2. `--database-url-stdin` — MongoDB connection URI.
3. Command stdin flags in spec declaration order (`--value-stdin`, `--values-stdin`, `--definition-stdin`).

Non-interactive invocations without `--passphrase-stdin` fail with a usage error; secrets are never accepted as argv.
