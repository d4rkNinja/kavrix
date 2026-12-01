# Legacy command inventory (historical working document)

> **Status: historical working document.** This page inventories the removed
> Node.js/TypeScript CLI at legacy commit `b98c9fc` (npm `kavrix@0.3.4`) as
> implemented — not as aspirational documentation. It exists to drive and verify
> the native Rust migration. It does **not** describe the current product, and no
> command listed here is necessarily implemented in the native executable. When
> the native CLI ships, native command documentation must be written against the
> native tree and this document remains migration evidence.
>
> Sources: `apps/cli/src/cli-registration.ts`, `apps/cli/src/execution/register.ts`,
> `apps/cli/src/structured-vault-commands.ts`, `apps/cli/src/credential-history-commands.ts`,
> `apps/cli/src/database-commands.ts`, `apps/cli/src/vault-transfer-commands.ts`,
> `apps/cli/src/import-env-command.ts`, `apps/cli/src/backup-command.ts`,
> `apps/cli/src/tui-command.ts`, `apps/cli/src/self-update.ts`,
> `apps/cli/src/stdin-frames.ts`, `apps/cli/test/public-command-help.test.ts`,
> and `docs/cli-reference.md` in the legacy tree.

## 1. Global surface facts

- Executable name: `kavrix` (single bin). `--version` prints the bare version
  string (read from the installed `package.json`, fail-closed if missing) and
  nothing else. Legacy version at the pinned commit: **0.3.4**.
- Root help is customized: a `New here? Run \`kavrix init\`…` hint line precedes
  the listing. `-h, --help` exists on commands; the root `help` command is
  disabled (`.helpCommand(false)`).
- **Zero command aliases exist anywhere in the CLI.** The public-help contract
  test asserts exactly **109 canonical public help routes and 0 alias routes**.
  Aliases (`ui`, `environment`, `group`, `credential`, the `credential history`
  route) were retired in 0.3.1. See §9 for the stale-comment problem.
- Hidden commands (registered and functional but absent from `--help` listings):
  `destroy`, `view`, `stats`, `has`, `recovery` (with subcommands), `vault`
  (with subcommands), `key` (with subcommands), `frames`. `destroy --help` still
  renders when explicitly requested.
- Bare `kavrix` with no arguments: on an interactive TTY (stdin **and** stdout
  TTY) it runs the interactive default (init onboarding on a fresh machine, else
  the TUI). Non-interactive or piped invocations fall through to Commander
  behavior (root help, exit 0 — the coverage test expects bare root help to
  render as a successful command).
- Usage errors (unknown command, bad flags) exit **2** with one sanitized
  `error:` line plus usage text on stderr; stdout stays empty. Unknown-command
  text: `error: unknown command '<name>'` printed exactly once.
- Stable exit codes (`packages/schemas/src/cli-exit-codes.ts`): `0` ok, `1`
  unclassified, `2` usage, `10` authentication, `11` credential missing, `12`
  authorization denied, `13` grant invalid/expired/exhausted, `14` invalid
  configuration, `15` datastore failure, `16` security-integrity failure, `17`
  confirmation required/declined, `18` execution/spawn failure. `kavrix run` and
  `kavrix agent run` additionally propagate the child's own exit code, and a
  child's signal death maps to conventional `128+n`.
- `--json`: machine-readable envelopes go to **stdout** as exactly one JSON
  document per line (compact `JSON.stringify`, no pretty printing), with the
  full C0/DEL/C1 control range (`\u0000`–`\u001f`, `\u007f`–`\u009f`)
  backslash-escaped at the output boundary. Non-interactive stdout is always
  ANSI-free regardless of `--json`. When `--json` is present the JSON error
  envelope `{"error":{"code","exitCode","message"}}` is emitted once and the
  human error line is not duplicated on stderr. Several commands treat
  non-TTY stdout as implying JSON even without the flag (see per-command notes).
- Terminal color is emitted only to color-capable TTYs and is disabled by
  `NO_COLOR` or `TERM=dumb`. All terminal-rendered untrusted text (names,
  labels) is control-sanitized.
- Secrets are never accepted in argv, flags, environment variables, or profile
  fields — only masked prompts or explicit `--*-stdin` frame flows. Mixed
  input (some frames, some prompts) is rejected: use stdin flags for every
  secret in a command, or masked prompts for all.
- Stdin frames: one secret per line, LF-separated (`\r\n` normalized), strict
  UTF-8, at most 7 frames per command, each frame bounded to 1 MiB; the input
  is read in a single pass and wiped after use. `kavrix frames` prints the
  per-command contract. Base64 frame variants exist for multiline/empty values.
- Repeated (collectable) flags use Commander option processors and accumulate
  in order: `--secret`, `--policy`, `--grant`, `--operation`, `--command`,
  `--hash` (execution family) and `--artifact` (destroy).
- Flag spellings: `--profile-config-dir` and `--config-dir` are two names for
  the same protected profile-registry directory; passing both with different
  values is rejected. `--config-dir` is the historical spelling on `db profile`
  subcommands; both spellings are accepted nearly everywhere.
- `--vault <id>` defaults to the literal string `default`, but the default is
  shadowed: when `--vault` is not explicit, the selected profile's stored
  default vault applies; if neither exists the command fails before reading
  secret input. `vaultWasDefaulted` tracking is part of the merged-options
  contract.
- MongoDB commands read the URI only by masked prompt or `--database-url-stdin`
  (or `--secrets-stdin` on `db` owner commands). The URI is never stored.
- Environment variables with behavioral effect: `NO_COLOR`, `TERM`,
  `XDG_CONFIG_HOME` (empty treated as unset), `KAVRIX_TUI_THEME`,
  `KAVRIX_TUI_MOUSE=0`, `KAVRIX_TUI_REDUCED_MOTION` / `PREFERS_REDUCED_MOTION`,
  `KAVRIX_TUI_NO_SPLASH=1`, `INK_SCREEN_READER`, `KAVRIX_DEBUG_CONNECT=1`
  (writes error stack to stderr — debug only). No secret-bearing variable is
  ever consulted.

## 2. Shared option blocks

The CLI composes flags from shared blocks; their text and order are part of the
public help surface.

**`addDatabaseOnlyOptions`** (legacy flat commands): `--datastore <type>`,
`--data-file <path>`, `--allow-insecure-transport`, `--database-url-stdin`,
`--database <name>`, `--collection <name>` (default `kavrix_vaults`).

**`addDatabaseOptions`** = the above + `--profile <id>`, `--config-dir <path>`,
`--profile-config-dir <path>`, `--passphrase-stdin`, `--session`.

**`addKeyOptions`**: `--key-file <path>` (default `./kavrix.key`; init without
`--data-file`/`--key-file` uses `~/.kavrix/`), `--vault <id>` (default
`default`).

**`addExecutionRoutingOptions`** (run/policy/grant/audit/agent): `--profile`,
`--profile-config-dir`, `--config-dir`, `--datastore`, `--data-file`,
`--database`, `--collection`, `--key-file`, `--database-url-stdin`,
`--passphrase-stdin`, `--allow-insecure-transport`, `--vault` (default
`default`). Note: no `--session` flag on the execution family.

**`addDatabaseVaultRoutingOptions`** (import/export/generate): `--profile`,
`--profile-config-dir`, `--vault`, `--datastore`, `--data-file`, `--database`,
`--collection`, `--key-file`, `--database-url-stdin`, `--passphrase-stdin`,
`--session`, `--allow-insecure-transport`.

**Structured-family routing** (`context`/`service`/`item`/`field`/`note`/
`item history`): `--vault` (default `default`), `--profile`,
`--profile-config-dir`, `--config-dir`, `--datastore`, `--data-file`,
`--database`, `--collection`, `--key-file`, `--database-url-stdin`,
`--passphrase-stdin`, `--allow-insecure-transport`. Note: no `--session` here
either.

**`db` owner-command routing**: `--profile`, `--profile-config-dir`,
`--config-dir`, `--datastore`, `--data-file`, `--database`,
`--database-collection`, `--vault-collection`, `--allow-insecure-transport`,
plus `--key-file` except on `db recovery use`. Secret input is
`--secrets-stdin` with `--passphrase-stdin` as a documented
same-frames compatibility alias.

## 3. Root public commands

### `kavrix init`
Set up the first encrypted vault. No positionals.
Flags: `--datastore <type>` (default `file`), `--data-file <path>`,
`--allow-insecure-transport`, `--database-url-stdin`, `--database <name>`,
`--collection <name>` (default `kavrix_vaults`), `--profile <id>`,
`--config-dir`, `--profile-config-dir`, `--passphrase-stdin`,
`--recovery-file <path>`, `--legacy`, `--no-tui`, `--json`, `--ascii`,
`--color`, `--no-color`, `--no-splash`, `--no-mouse`, `--key-file <path>`
(default `./kavrix.key`), `--vault <id>` (default `default`).

Behavior split:
- Bare interactive TTY with no routing flags: Ink TUI onboarding by default
  (four-step classic flow under `--no-tui`): welcome → storage choice
  (1=file default / 2=mongodb) → destinations → protected creation. Creates a
  database container, one default vault, and a recovery kit; verifies the kit
  before selecting the profile; blank destinations resolve under `~/.kavrix`;
  writes the non-secret `config.toml` onboarding reference there.
- `--json`: non-interactive scripted init, requires stdin frames; skips all
  prompts.
- Explicit routing or non-TTY: legacy version-2 single-vault compatibility
  init. `--legacy` forces the v2 form explicitly even in guided contexts.
- Stdin frames: `passphrase, passphrase-confirm[, recovery-passphrase,
  recovery-passphrase-confirm when --recovery-file]`; `init --legacy`:
  `[mongodb-url,] passphrase, passphrase-confirm`.
- Output: JSON object `kind: "legacy-v2"` or database-container metadata with
  vault id, store location, key-file path.

### `kavrix add <name>`
Encrypt and store one secret. `--value-stdin` / `--value-stdin-base64`
(mutually exclusive — passing both is an error), `--overwrite`, `--json`.
Empty values stored via base64 frame are stored but cannot be injected by
`run` (exit 14 at injection time). Default output is JSON
(`{"saved":true,"name","revision"}`), including on TTY — `--json` is
documented as "the default" for this command. Stdin frames:
`[mongodb-url,] passphrase, value`.

### `kavrix get <name>`
Show one credential, masked by default. `--reveal` prints plaintext to stdout;
`--json` emits masked machine output (documented default). Output includes
`name`, `value` (`[REDACTED]` unless revealed), `revision`. Reveal is
policy-gated when stored policies cover the credential. Stdin frames:
`[mongodb-url,] passphrase`.

### `kavrix ls [pattern]`
Optional positional glob/substring pattern (`*`, `?`). `--limit <count>`
(string-valued, default `'50'`), `--json`, `--ignore-case` (boolean default
`true`), `--case-sensitive` (override). No pattern → list all names; with
pattern → search/filter. JSON emitted when `--json` or stdout is non-TTY:
`{"revision","names":[…]}`. Stdin frames: `[mongodb-url,] passphrase`.

### `kavrix rm <name>`
Delete one credential. `--json` (default). Output
`{"removed":true,"name","revision"}`. Stdin frames: `[mongodb-url,] passphrase`.

### `kavrix mv <from> <to>`
Rename keeping the encrypted value. `--json` (default). Refuses an existing
destination. Stdin frames: `[mongodb-url,] passphrase`.

### `kavrix doctor`
Decrypt and validate the local vault without revealing values. `--json`
(default), plus `--heal`, `--dry-run`. Exit non-zero on findings per the
health contract. Stdin frames: `[mongodb-url,] passphrase`.

### `kavrix doctor health`
Fail-closed health checks. `--accept-current` (re-anchor rollback anchor only
after manual verification), `--heal`, `--dry-run`, `--json`. Heal repairs:
incomplete unbound profiles, dangling selection pointers, owner-only ACL/mode
drift on key/data-file parents and the Kavrix artifact home. Never recovers
passphrases, never deletes data files. Stdin frames: `[mongodb-url,] passphrase`.

### `kavrix status`
Show CLI version, selected profile, routing mode. No key/db options beyond
`--profile`, `--config-dir`, `--profile-config-dir`; `--json`. Missing
registry reports `unconfigured`. Always prints the resolved profile-config
directory (default `$XDG_CONFIG_HOME/kavrix` or `~/.config/kavrix`).

### `kavrix session`
Group: OS keychain-gated unlock sessions.
- `session enable` — `--ttl-hours <hours>` (default 12; valid range 1–8760),
  `--passphrase-stdin`, `--json`, plus profile-selection flags. Seals unlock
  material beside the key file (`<key-file>.session`) with the wrapping key in
  the OS credential store (macOS Keychain via `security`, Linux Secret Service
  via `secret-tool`, Windows PasswordVault via PowerShell helper).
- `session status` — `--json` (documented default).
- `session revoke` — removes both halves; `--json` (documented default).

### `kavrix run`
`run [options] -- <executable> [args...]`. `allowUnknownOption` +
`allowExcessArguments` are set. `--` is recommended but not required when the
child has no option-like arguments; the child may be remaining arguments.
Flags: `--secret <mapping>` (repeatable, `VAR=NAME`), `--environment <name>`,
`--config <path>`, `--no-config`, `--policy <id>` (repeatable), `--grant <ref>`
(repeatable, grant id **or credential name**), `--json` + execution routing
options. `--environment` requires a project file and conflicts with
`--no-config`; both are recovered fail-closed even when Commander leaves them
in excess arguments. Project file discovery: exactly one of `kavrix.yaml` /
`kavrix.yml` / `kavrix.json` in cwd unless `--config` is explicit; multiple or
malformed defaults fail closed. Behavior: decrypts only named credentials,
injects into exactly one child's environment, mirrors the child exit code,
`128+n` on signal death. `--json` captures bounded child output (64 KiB per
stream) with injected values redacted; output-limit kill → exit 143,
`termination: "output-limit"`. Successful non-JSON runs print nothing of their
own (the child owns the terminal). Empty credential values cannot be injected
(exit 14). Windows `.cmd`/`.bat` command scripts are refused as targets. Stdin
frames: `[mongodb-url,] passphrase`.

### `kavrix policy`
Group for stored permission policies. All subcommands accept execution routing
options and `--json` (except where noted).
- `policy mode [mode]` — read or set the vault-encrypted execution policy mode
  (`optional`/`required`). Optional positional.
- `policy candidates` — review inert imported policy candidates.
- `policy import <id>` — approve one candidate; refuses an existing policy id.
- `policy snapshot` — one authenticated read of policies+grants+audit.
- `policy create <id>` — create/replace; definition flags below.
- `policy check <id> -- <executable> [args...]` — simulate; requires the
  literal `--` pass-through enforced by a pre-action hook (usage error 2 with
  command-local help when missing/misplaced). Exit 0 allow, 12 deny, 17 when
  the real run would require confirmation.
- `policy explain <id> -- <executable> [args...]` — same contract; exit 0 even
  for deny/confirm; emits the ordered rule trace.
- `policy lint` — errors exit 14; warnings alone exit 0.
- `policy diff <id>` — same definition flags as create; previews semantic
  tightening/widening.
- `policy suggest` — `--limit <count>` (string, default `'100'`).
- `policy list`, `policy show <id>`, `policy remove <id>`.

Policy definition flags (create/diff): `--secret <name>`,
`--operation <json>` (repeatable; exact `{"command","args":[…]}` vectors),
`--command <name>` (repeatable), `--hash <pin>` (repeatable,
`COMMAND=SHA256HEX`), `--env <variable>`, `--reveal`, `--deny`,
`--ttl <duration>` (`15m`/`12h`/`7d` shape), `--workdir <path>`,
`--max-uses <count>` (parse-time validated positive int ≤ 7 digits),
`--require-confirmation [spec]` (optional value: bare flag = always; comma
list = first-argument tokens).

### `kavrix grant`
Group for temporary consumable grants. **Creation flags live only on the
parent** `grant` command: `--operation` (repeatable), `--json`, `--command`
(repeatable), `--hash` (repeatable), `--env`, `--ttl`, `--max-uses`, plus
execution routing options. They may be written before or after
`create <secret>` because trailing parent flags land in the parent's option
bag and are merged down the hierarchy. Subcommands:
- `grant create <secret>` — issue one grant. `--ttl` is **required at
  implementation level** (missing → exit 14). `grant create --help` appends
  the inherited creation-option help. Stdin frames: `[mongodb-url,] passphrase`.
- `grant list` — live status including fail-closed `clock-invalid`.
- `grant show <grantId>`.
- `grant revoke <grantId>` — an invalid id shape is a usage error.

> **Bare `grant <secret>` uncertainty — see §9.1.** The bare form does **not**
> create grants in the shipped CLI despite a source comment implying it does.

### `kavrix audit`
`--limit <count>` (string, default `'100'`; implementation accepts 1–999 per
the execution-side parser), `--json` + execution routing. Renders bounded
sanitized metadata, never secret values.

### `kavrix agent`
- `agent run` — required `--agent <name>`; `--config <path>`, `--dry-run`,
  `--json` + execution routing. `allowUnknownOption`/`allowExcessArguments`.
  Starts the agent process with only `KAVRIX_AGENT_BROKER` /
  `KAVRIX_AGENT_TOKEN` in its environment; propagates child exit code.
- `agent exec <permission>` — `--dry-run`, `--config <path>`, `--json`;
  `allowUnknownOption`/`allowExcessArguments`; the operation follows `--`.
  No routing/unlock options on `exec` itself (it talks to the broker).

### `kavrix tui`
Full-screen interactive app; requires TTY stdin+stdout (non-TTY errors
non-zero). Flags: `--ascii`, `--color`, `--no-color`, `--no-splash`,
`--no-mouse`, `--theme <id>` (`gold`, `ocean`, `magma`, `forest`, `violet` —
see feature inventory), `--profile-config-dir`, `--config-dir`,
`--allow-insecure-transport`.

### `kavrix update`
Self-update for global npm installs only. `--check`, `--json`, `--tag
<dist-tag>` (default `latest`), `--registry <url>` (https only; http only for
localhost; no embedded credentials). `--check` exits 0 even on query failure;
non-TTY stdout is always JSON `{installed, latest, updateAvailable, channel,
action, error?}`; unsupported install layouts (Homebrew, pnpm, yarn, npx,
dev checkouts) exit 14. Never reads vault secrets.

### `kavrix backup`
- `backup create` — required `--file <path>`; `--include-firewall`,
  `--profile`, `--profile-config-dir`, `--config-dir`, `--passphrase-stdin`,
  `--overwrite`, `--json`. File-datastore profiles only; 128 MiB plaintext
  ceiling. Stdin frames: `backup-passphrase, backup-passphrase-confirm`.
- `backup verify` — required `--file`; `--passphrase-stdin`, `--json`. Wrong
  passphrase and tampering are indistinguishable (exit 10); malformed documents
  exit 16. Frames: `backup-passphrase`.
- `backup restore` — required `--file` and `--data-file`; `--passphrase-stdin`,
  `--overwrite`, `--json`. Frames: `backup-passphrase`.
- `backup restore-firewall` — required `--file`; `--overwrite`, `--json` +
  execution routing options. Restores policies and bounded audit; discards all
  archived grants. Frames: `[mongodb-url,] passphrase, archive-passphrase`.

### `kavrix import`
- `import env` — required `--file <path>`; `--prefix <prefix>`,
  `--delete-source`, `--overwrite`, `--json` + database-vault routing
  (including `--session`). Strict `.env` parsing (`KEY=value`, optional
  `export ` prefix, `#` comments, blank lines; no quote stripping; malformed
  lines fail with line numbers before any unlock). Atomic all-or-nothing vault
  update. Database-container profiles only. Frames: `[mongodb-url,] passphrase`.
- `import archive` — required `--file`; `--prefix`, `--overwrite`, `--json` +
  routing. Archive parsed before unlock is requested. Structured import
  requires an empty vault unless `--overwrite`. Frames: `[mongodb-url,]
  passphrase, archive-passphrase`.

### `kavrix export`
Required `--file <path>`; `--structured`, `--include-policies` (only with
`--structured`), `--prefix`, `--overwrite`, `--json` + database-vault routing.
Empty prefix selection exits 11. Archive ceiling: 10,000 entries / 64 MiB.
Frames: `[mongodb-url,] passphrase, archive-passphrase,
archive-passphrase-confirm`.

### `kavrix generate [name]`
Optional positional name. `--length <count>` (string, default `'32'`, range
8–1024), `--format <format>` (default `password`; also `hex`, `base64url`),
`--no-lowercase`, `--no-uppercase`, `--no-digits`, `--no-symbols`,
`--exclude-ambiguous` (removes `I l 1 O 0 o |`), `--reveal`, `--overwrite`,
`--json` + database-vault routing. Name + `--reveal` together is usage error
2. Bare `generate --reveal` reads no secret input. Storing requires a
database-container profile. Frames: `[mongodb-url,] passphrase` when storing.

## 4. Structured hierarchy commands (public)

All take the structured-family routing block; all take `--json`.

**`kavrix context`** — `create <name>` (`--environment <name>`), `list`
(`--tree` for the bounded hierarchy snapshot: 20 contexts / 20 services per
context / 30 items per service, `truncated: true` marker), `rename <from>
<to>`, `remove <name>` (empty contexts only).

**`kavrix service`** — `create <name>`, `list`, `rename <from> <to>`,
`remove <name>`; every subcommand requires `--context <name>`.

**`kavrix item`** — `create <title>`, `list`, `show <title>`, `rename <from>
<to>`, `remove <title>`; all require `--context` and `--service`.
**`kavrix item history`** — `list <title>` (`--limit` default `'50'`, max
500), `show <title> <version>`, `restore <title> <version>`; all require
`--context` and `--service`. Metadata only; restore writes a fresh revision.

**`kavrix field`** — all require `--context`, `--service`, `--item`.
`set <name>` requires `--type <type>` (canonical types `username`, `password`,
`api-key`, `url`, `certificate`, `totp-secret`, `recovery-code-list`, `json`,
`environment-map`; accepted aliases include `totp-seed`, `recovery-code`);
`--value-stdin`/`--value-stdin-base64`; `--sensitive` / `--public`. `list`.
`get <name>` with `--reveal` / `--reveal-base64`. `remove <name>` (archives
rather than discards; the default context/service/`value` field anchors are
not removable).

**`kavrix note`** — all require `--context` and `--service`; positionals carry
`<item>` first: `list <item>`, `add <item> <title>` (`--content-stdin` /
`--content-stdin-base64`, `--sensitive`, `--pin` / `--no-pin` default
unpinned), `show <item> <noteId>` (`--reveal`), `remove <item> <noteId>`
(archives inside the item aggregate).

## 5. `kavrix db` advanced group (public)

**`db profile`** — `add <id>` requires `--datastore <type>` and `--key-file
<path>`; optional `--database-id`, `--database`, `--database-collection`,
`--vault-collection`, `--data-file`; `--json`. `list`, `use <id>`, `status`,
`remove <id>` (removing current clears selection). All accept
`--config-dir`/`--profile-config-dir` and `--json`. Registry: protected
`datastore-profiles.json`, version 1 readable, mutations publish version 2.

**`db init`** — routing + `--secrets-stdin`/`--passphrase-stdin`, `--json`
(default). Frames: `[mongodb-url,] label, passphrase, passphrase-confirm`.
**`db status`** — `--json`. Frames: `[mongodb-url,] passphrase`.
**`db key status`** — same handler as db status; `--json`.
**`db key create`** — required `--output-key-file <path>`; `--json` (default).
File datastore only. Frames: `[mongodb-url,] passphrase, share-passphrase,
share-passphrase-confirm`.
**`db doctor health`** — `--accept-current`, `--heal`, `--dry-run`, `--json`.
**`db recovery create`** — required `--recovery-file`; `--json` (default).
**`db recovery verify`** — required `--recovery-file`; `--json` (default).
**`db recovery status`** — `--json`.
**`db recovery revoke <slotId>`** — positional slot id; refuses the final
active slot.
**`db recovery use`** — required `--recovery-file` and `--output-key-file`;
optional `--anchor-file`; no `--key-file` routing flag. Rotates owner access:
the previous owner key stops working.
**`db vault create`** — `--json`. Frames: `[mongodb-url,] passphrase, label`.
**`db vault list`** — `--show-labels` (otherwise `[REDACTED]`), `--json`.
**`db vault status <vaultId>`** — `--show-labels`.
**`db vault rename <vaultId>`** — frames: `[mongodb-url,] passphrase, label`.
**`db vault use <vaultId>`** — authenticates then stores the default.
**`db vault remove <vaultId>`** — `--json`. Requires exact typed confirmation
`REMOVE <vaultId>` (frame or interactive prompt); wrong/missing confirmation
cancels; a failed removal never advances the anchor.
**`db ping`** — requires `--datastore mongodb`; `--data-file`, `--database`,
`--collection` (default `kavrix_vaults`), `--database-url-stdin`,
`--allow-insecure-transport` + profile selection. Output `{"connected":true,…}`.
**`db migrate`** — required `--source-profile`, `--destination-profile`,
`--source-vault`; `--profile-config-dir`/`--config-dir`, `--initialize`,
`--secrets-stdin`, `--allow-insecure-transport`. Frames without `--initialize`:
`[mongodb-url,] source-passphrase, destination-passphrase,
migrated-vault-label`; with `--initialize` (file destination): 7 frames —
`[mongodb-url,] source-passphrase, expected-source-label,
destination-passphrase, destination-passphrase-confirm, database-label,
vault-label`.

## 6. Hidden legacy commands

**`kavrix destroy`** — hidden; owns `--help`. Database+key options,
`--confirmation-stdin`, `--artifact <path>` (repeatable, default `[]`).
Two exact typed confirmations: `DESTROY <vaultId>` then `DELETE REVISION
<rev> <12-char uppercase hex challenge>`; the challenge is printed to stderr
before input. Deletes the datastore document/file, then anchor, key file, and
validated same-vault artifacts (a portable-key artifact pulls in its adjacent
`.anchor`). Applies to legacy v2 single-vaults only. See §9.2 for the
frame-order discrepancy.

**`kavrix view [name]`** — dashboard or one credential card. `--reveal`
(interactive terminal only), `--json`. Stdin frames: `[mongodb-url,] passphrase`.
**`kavrix stats`** — `--json`. Health/record statistics, no values.
**`kavrix has <name>`** — `--json`; existence check without value disclosure.

**`kavrix recovery`** (legacy v2 group — modern profiles are redirected to
`db recovery` with a hard error):
- `recovery create` — `--recovery-file`, `--json` (default), `--overwrite`,
  `--recovery-passphrase-stdin`, `--secrets-stdin` (documented as an alias
  reading the same frames). Frames: `key-passphrase, recovery-passphrase`.
- `recovery verify` — `--key-file` (default `./kavrix.key`), `--recovery-file`,
  `--recovery-passphrase-stdin`, `--passphrase-stdin` (documented compatibility
  alias), `--json` + db-only/profile options. Frames: `recovery-passphrase`.
- `recovery revoke <slotId>` — positional; database+key options.
  Frames: `key-passphrase`.
- `recovery status` — `--json` + db-only/profile/vault options. Reads no secrets.
- `recovery use` — `--key-file` (default), `--recovery-file`,
  `--output-recovery-file`, `--recovery-passphrase-stdin`,
  `--new-passphrase-stdin`, `--output-key-file`, `--destination` (alternative
  spelling for the destination key path — implementation uses
  `outputKeyFile ?? destination`), `--overwrite`. Frames:
  `recovery-passphrase, new-key-passphrase, new-key-passphrase-confirm`.

**`kavrix vault`** — `list` (`--json` default; MongoDB legacy collections),
`status` (+ `--vault`). Non-secret metadata only.
**`kavrix key`** — `status`, `verify` (same handler), `copy`
(`--output-key-file`/`--destination`, `--overwrite`, `--new-passphrase-stdin`;
frames `source-passphrase, new-passphrase, new-passphrase-confirm`), `rewrap`
(`--new-passphrase-stdin`; same frames shape). Key-only options include
`--key-file` (default `./kavrix.key`), `--source <path>`,
`--passphrase-stdin`, `--json`.

**`kavrix frames [command...]`** — variadic optional positional,
`allowUnknownOption`, hidden. Bare invocation prints every contract; a command
path prints one; unknown input exits 2 with a control-sanitized message listing
candidate matches. Contract keys may themselves contain `|` alternates and flag
tokens (e.g. `db migrate --initialize --secrets-stdin (file destination)`).

## 7. Stdin frame contract table (legacy, verbatim)

From `STDIN_FRAME_CONTRACTS` (`apps/cli/src/stdin-frames.ts`); `[mongodb-url,]`
means the frame is present only for MongoDB datastores with the matching stdin
flag:

| Command | Frames in order |
| --- | --- |
| `init` | `passphrase, passphrase-confirm[, recovery-passphrase, recovery-passphrase-confirm when --recovery-file]` |
| `init --legacy` | `[mongodb-url,] passphrase, passphrase-confirm` |
| `add` | `[mongodb-url,] passphrase, value` |
| `get` / `ls` / `view` / `stats` / `has` / `rm` / `mv` / `doctor` / `doctor health` | `[mongodb-url,] passphrase` |
| `recovery create` | `key-passphrase, recovery-passphrase` |
| `recovery verify` | `recovery-passphrase` |
| `recovery use` | `recovery-passphrase, new-key-passphrase, new-key-passphrase-confirm` |
| `recovery revoke` | `key-passphrase` |
| `recovery status` | none |
| `key copy` | `source-passphrase, new-passphrase, new-passphrase-confirm` |
| `key rewrap` | `old-passphrase, new-passphrase, new-passphrase-confirm` |
| `db init` | `[mongodb-url,] label, passphrase, passphrase-confirm` |
| `db status` / `db key status` / `db doctor health` / `db vault list` / `db vault status` / `db vault use` / `db recovery status` / `db recovery revoke` | `[mongodb-url,] passphrase` |
| `db vault create` / `db vault rename` | `[mongodb-url,] passphrase, label` |
| `db vault remove` | `[mongodb-url,] passphrase, "REMOVE <vaultId>"` |
| `db key create` | `[mongodb-url,] passphrase, share-passphrase, share-passphrase-confirm` |
| `db recovery create` | `[mongodb-url,] passphrase, rec-passphrase, rec-passphrase-confirm` |
| `db recovery verify` | `[mongodb-url,] passphrase, rec-passphrase` |
| `db recovery use` | `routing frames, then recovery-passphrase, new-passphrase, new-passphrase-confirm` |
| `context/service/item/field/note/item history` family | `[mongodb-url,] passphrase` (+ `value` for `field set`, + `note-content` for `note add`) |
| `policy` family (all), `grant` family, `audit`, `run` | `[mongodb-url,] passphrase` |
| `db migrate` (no initialize) | `[mongodb-url,] source-passphrase, destination-passphrase, migrated-vault-label` |
| `db migrate --initialize` (file destination) | `source-passphrase, expected-source-label, destination-passphrase, destination-passphrase-confirm, database-label, vault-label` (MongoDB source prepends its URL = 7 frames; MongoDB destination initialization is rejected before input) |
| `destroy` | documented `passphrase[, mongodb-url], "DESTROY <vaultId>", "DELETE REVISION <rev> <challenge>"` — **see §9.2 discrepancy** |
| `backup create` | `backup-passphrase, backup-passphrase-confirm` |
| `backup verify` / `backup restore` | `backup-passphrase` |
| `backup restore-firewall` | `[mongodb-url,] passphrase, archive-passphrase` |
| `import env` | `[mongodb-url,] passphrase` |
| `import archive` | `[mongodb-url,] passphrase, archive-passphrase` |
| `export` | `[mongodb-url,] passphrase, archive-passphrase, archive-passphrase-confirm` |
| `generate` | `[mongodb-url,] passphrase` when storing; none for bare `--reveal` |

## 8. Output-shape notes for automation

- JSON is newline-terminated compact JSON, one document per line. Success
  envelopes observed in the tree include: `{saved,…}`, `{removed,…}`,
  `{added:true,profile}`, `{profiles:[…]}`, `{selected,…}`, `{current,…}`,
  `{destroyed:true,vaultId,datastore,target,keyFile,anchorFile}`,
  `{connected:true,…}`, `{name,value,revision}`, `{revision,names}`.
- Non-TTY stdout flips several human commands to JSON even without `--json`
  (`ls`, `view`, `stats`, `has`, `doctor` reports, `update`). Human TTY
  rendering uses sanitized `key=value`-ish record lines for the execution
  family (see `formatRecordLine` in `execution/commands.ts` — ordering and
  spacing are observable contract).
- `grant`/`policy` human rows render `status=`, `expires=`, `remainingUses=`,
  `createdByPolicy`/`agentPermission` provenance; lint renders severity-first
  rows; audit renders `actor= action=` rows. These are stable enough that
  legacy tests pin them.
- Error envelope: `{"error":{"code":<CLI_ERROR_CODE>,"exitCode":<n>,"message"}}`.
  Error codes: `OK`, `UNCLASSIFIED_FAILURE`, `USAGE_ERROR`,
  `AUTHENTICATION_FAILED`, `CREDENTIAL_MISSING`, `AUTHORIZATION_DENIED`,
  `GRANT_INVALID`, `INVALID_CONFIGURATION`, `DATASTORE_FAILURE`,
  `SECURITY_INTEGRITY_FAILURE`, `CONFIRMATION_REQUIRED`, `EXECUTION_FAILED`.
  Session/database failures map: authentication→10, not-found→11,
  duplicate/invalid→14, binding/rollback→16, else 15. Runner spawn-miss → 18;
  runner environment rejection → 14.
- Unlock passphrase attempts below the 16-byte minimum still reach
  authentication (exit 10) rather than length validation — only new/creation
  passphrases enforce the minimum upfront.

## 9. Honest discrepancies and uncertainties

### 9.1 The "bare grant form" does not exist as a creation form
`execution/register.ts` (lines 302–304) comments: *"Creation flags live ONLY
on the parent so the bare `grant <secret>` form and `grant create` share one
option surface."* This comment is misleading. Verified empirically against
commander 15.0.0 (the exact locked dependency): `kavrix grant mysecret` fails
with `error: unknown command 'mysecret'` because the parent `grant` command
has no action handler and no positional. The only "bare" grant form that
actually exists is **consumption**: `run --grant <credential-name>` resolving a
grant by credential name instead of grant id (documented in cli-reference §10
and covered by `execution-run-grants.test.ts`). The true reason creation flags
live on the parent is so they can be written **before or after**
`create <secret>` (commander absorbs trailing parent-level flags into the
parent's option bag, and the CLI merges the hierarchy). Migration decision
needed: either implement the documented-ish bare creation sugar deliberately
(and specify it), or treat `grant create <secret>` as canonical. Compatibility
with the legacy binary favors the latter, since the legacy binary rejects the
bare form.

### 9.2 `destroy` stdin frame order contradicts the frames reference
`STDIN_FRAME_CONTRACTS.destroy` documents:
`passphrase[, mongodb-url], "DESTROY <vaultId>", "DELETE REVISION <rev> <challenge>"`
— passphrase first, MongoDB URL optionally second. The implementation
(`readDestroyStdin` in `local-vault-cli.ts`) actually reads secrets in the
order `['database-url', 'passphrase']` for MongoDB — URL **first**, matching
every other command's `[mongodb-url,]` prefix convention, and expects exactly
`secretCount + 2` frames. So for MongoDB the real order is
`mongodb-url, passphrase, DESTROY…, DELETE REVISION…` while the frames table
(and therefore `kavrix frames destroy` output) implies the reverse. For the
file datastore there is only one secret so the contract coincidentally holds.
The native implementation must pick the implementation order (URL first) for
consistency, and the legacy frames entry should be treated as a documentation
bug. Uncertainty: no legacy test was located that pins the MongoDB destroy
frame order end-to-end, so treat this as *probably undocumented
implementation-wins* rather than a fully proven behavioral contract.

### 9.3 Stale alias comments
Two modules carry comments that describe aliases which no longer exist:
- `structured-vault-commands.ts` header claims `context`/`environment`,
  `service`/`group`, `item`/`credential` "share one command object" as aliases.
- `credential-history-commands.ts` claims `credential` is "the shared alias of
  the structured `item` command object" and even probes
  `command.aliases().includes('credential')` when attaching the history group.

In reality **no `.alias()` call exists anywhere in the CLI** and the public-help
contract test asserts zero alias routes (aliases were retired in 0.3.1). The
probe still works only because it also matches `command.name() === 'item'`.
Documentation (`cli-reference.md` §3) correctly says "`context`, `service`,
and `item` are the only spellings." Migration guidance: the native CLI must
keep zero aliases (any reintroduction is a surface change requiring explicit
review) and must not copy the stale comments.

### 9.4 `--session` coverage is uneven
`--session` exists on the legacy flat database commands (`addDatabaseOptions`)
and the transfer family (`addDatabaseVaultRoutingOptions`), but **not** on the
execution family, structured family, or `db` owner commands. Whether this is
deliberate or an oversight is not recorded in the tree. The TUI uses session
unlock internally regardless.

### 9.5 Counted surfaces worth re-verifying during implementation
- The public-help contract test pins **109 canonical routes**; any native
  surface comparison should recount rather than assume this document's table
  is exhaustive to the same number.
- `--limit` is a string-valued Commander option (`'50'`/`'100'` defaults) parsed
  late with different bounds per command (`ls` vs audit vs history vs suggest);
  exact per-command bounds should be re-read from implementation when
  replicating, not from help text.
- `db recovery use` and legacy `recovery use` expose both `--output-key-file`
  and `--destination`; the implementation resolves `outputKeyFile ??
  destination` — the precedence when both are supplied is implicit, not
  documented.
