# Implemented credential CLI surface

The routes below are wired to the shared credential, organization, and migration services. `item history list|show|restore` are wired to the authenticated history service (`restore` requires `--yes` or an interactive confirmation). Credential-area routes that remain deferred: `context *`, `service *`, `stats`, and the legacy-shaped `note add` adapter (see the notes section).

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

## Organization routes (folders and tags)

- `folder create <name>` — `--parent <ref>` (id/exact name/normalized name/`/`-path), `--description`, `--icon`, `--color`, `--sort-order`.
- `folder list` (`--parent <ref>` / `--root`), `folder tree`, `folder show <ref>` — metadata-only output.
- `folder rename <ref> <new-name>`; `folder edit <ref>` — `--name`/`--description`/`--icon`/`--color`/`--sort-order` plus `--clear-description`/`--clear-icon`/`--clear-color` (the name can never be cleared).
- `folder move <ref>` — `--parent <ref>` or `--root`.
- `folder remove <ref>` — `--strategy empty|move-contents-to-parent|move-contents-to-root|recursive`; non-empty removal and `recursive` require interactive confirmation or `--confirm` (`--recursive` additionally requires the strategy flag).
- `credential move <name> --folder <ref>` / `--root` — atomic move of one or more credentials (positional names plus `--credential` repetitions, 1–100 total); duplicates rejected.
- `credential list` organization filters: `--folder <ref>`, `--include-descendants`, `--unfiled`, repeatable `--tag`, `--match-any`, `--without-tags`.
- `credential create`/`add`/`edit` accept `--folder <ref>` and repeatable `--tag`.
- `tag create <name>` (`--color`); `tag list` (`--query`); `tag show <ref>`; `tag rename <ref> <new-name>`; `tag edit <ref>` (`--name`/`--color`/`--clear-color`); `tag assign|unassign <credential> --tag <ref>...`; `tag merge <source> <target>`; `tag remove <ref>` (`--confirm` when in use).

## Secure-note routes

- `note create <title>` — content exclusively through `--content-stdin` or `--content-stdin-base64` protected frames (never argv; mutually exclusive). `--credential <ref>` attaches the note; otherwise `--folder <ref>`/repeatable `--tag` apply. `--format plain|markdown`, `--sensitivity sensitive|standard` (default sensitive), `--pin`.
- `note list` — `--credential`/`--folder`/`--tag`/`--pinned`/`--query`/`--include-archived`/`--limit` filters; metadata only.
- `note show <ref>` — masked metadata; `--reveal` prints content plaintext after the confirmation gate (sensitive notes always require confirmation).
- `note edit <ref>` — `--content-stdin`/`--content-stdin-base64` replacement, `--new-title`, `--format`, `--sensitivity` with `--confirm-downgrade`, `--folder`/`--clear-folder`, `--tag`/`--clear-tags`; attached notes reject folder/tag mutation.
- `note rename <ref> <new-title>`; `note pin|unpin <ref>`; `note remove <ref>` (`--confirm`).
- There is no `note copy` CLI route; clipboard copy exists on TUI and desktop only.
- Compatibility deviation: legacy `note list|add|show|remove <item> --context … --service …` shapes are not preserved. The legacy-shaped `note add` route parses but still delegates to the fail-closed `UNIMPLEMENTED` path — use `note create` instead. This is recorded in `docs/migration/command-compatibility.md`.

## Migration routes

- `migrate preview [--vault <id>] [--json]` — read-only combined inspection/dry-run of the legacy context/service → folder/tag mapping with the full conflict report.
- `migrate apply --backup-file <path> [--vault <id>] [--confirm] [--json]` — verified migration-scoped encrypted backup, explicit confirmation, atomic single-mutation apply, post-migration verification. CLI-only; see `docs/migration/organization-migration.md` for the backup-format and no-restore-workflow limitations.

## Protected stdin-frame order

Frames are strict UTF-8 lines (CRLF normalized, at most 1 MiB each, at most 5 total):

1. `--passphrase-stdin` — vault passphrase.
2. `--database-url-stdin` — MongoDB connection URI.
3. Command stdin flags in spec declaration order (`--value-stdin`, `--values-stdin`, `--definition-stdin`).

Non-interactive invocations without `--passphrase-stdin` fail with a usage error; secrets are never accepted as argv.
