# Command compatibility

## Baseline

Legacy 0.3.4 has 109 canonical public help routes, zero aliases, hidden functional routes, and 106 executable leaf routes in the current Rust catalog. The detailed byte-level inventory is `docs/migration/command-inventory.md`.

## Compatibility classes

- **Exact preserve:** same route, arguments, stdin frames, output, exit behavior.
- **Adapter preserve:** legacy route remains, internally maps to simplified service/model.
- **Simplified addition:** new beginner route delegating to same operation.
- **Intentional deviation:** behavior differs and is documented/approved.
- **Deprecated/replaced:** npm self-update and generation-specific flows.
- **Internal only:** hidden routes remain hidden unless product decision exposes them.

## Namespace adaptation matrix

The exact leaf-by-leaf legacy inventory remains `docs/migration/command-inventory.md`. This matrix records how the revised product model adapts those namespaces without duplicating business logic.

| Legacy namespace/command | Target product mapping | Compatibility disposition |
| --- | --- | --- |
| `init` | system onboarding + default storage/vault creation | Adapter preserve; simplify UX |
| `add` | simple credential create | Exact/adapter preserve; same operation as future `credential create` where semantics match |
| `get` | credential show/reveal workflow | Exact/adapter preserve; masking and authorization unchanged |
| `ls` | credential list/search | Exact/adapter preserve; enhanced filtering may be additive |
| `rm` | credential remove/archive | Exact/adapter preserve; destructive semantics must remain explicit |
| `mv` | credential rename/move compatibility | Exact/adapter preserve; must not become folder-path reinterpretation for flat names containing `/` |
| `doctor`, `doctor health`, `status` | system diagnostics/status | Adapter preserve; unified safe summaries |
| `session` | session management | Exact/adapter preserve; precise vault/broker session distinction required |
| `run` | secure execution | Exact preserve unless explicitly approved; process semantics are high-risk compatibility surface |
| `policy` | policy management | Exact/adapter preserve; guided presets are additive adaptations |
| `grant` | grant management | Exact/adapter preserve; canonical `grant create` remains authoritative |
| `audit` | activity/audit query | Adapter preserve; “Activity” is the user-facing simplification |
| `agent` | agent configuration/run/broker operations | Exact/adapter preserve; core differentiator |
| `tui` | Ratatui TUI launch | Behavioral adaptation; Ink internals are not compatibility requirements |
| `update` | native update/distribution | Replace; npm self-update is intentionally not preserved as-is |
| `backup` | backup/verify/restore | Exact/adapter preserve |
| `import`, `export` | data transfer/import/export | Exact/adapter preserve plus guided UX |
| `generate` | secret generation/direct storage | Exact/adapter preserve |
| context/service/item/field/note/history hierarchy commands | credential, field, note, folder, and history operations | Compatibility adapters; internal legacy names may remain in storage but not mandatory user concepts |
| `db` advanced group | storage, vault, key, recovery, migration advanced operations | Preserve advanced namespace unless a documented simplification delegates to it |
| hidden `destroy`, `view`, `stats`, `has`, `recovery`, `vault`, `key` | advanced/destructive/key/recovery/introspection compatibility | Hidden status remains deliberate; do not expose accidentally |
| hidden `frames` | stdin-frame introspection | Preserve; implemented alongside the credential surface |

## Simplified command approval rule

The simplified commands in `docs/contracts/cli-commands.md` are not final executable compatibility commitments. Before implementation each one must name its backing operation ID from `docs/contracts/application-operations.md`, its legacy equivalent or enhancement classification, argument mapping, output differences, authorization equivalence, tests, and documentation updates. A simplified command and its advanced equivalent must dispatch to the same application operation.

## Current known gaps/deviations

1. Rust unknown-command error currently uses clap wording `error: unrecognized subcommand '…'` instead of legacy `error: unknown command '…'`.
2. `kavrix init` is implemented for the modern database-container onboarding path with narrow local CLI evidence; this is not legacy v2 initialization parity. The credential/template/vault/item/field surface (see "Simplified credential surface" below) is also implemented over `CredentialService`; all other non-credential feature workflows generally remain scaffolded or fail closed as `UNIMPLEMENTED`. Credential evidence is compile/unit-level — there is no interactive PTY, cross-interface parity-matrix, or cross-platform evidence yet; parsing is not parity.
3. `--version` reports Rust package version, not legacy compatibility version.
4. No aliases exist; adding aliases is a deliberate surface change.
5. Bare `kavrix` invocation does not implement the legacy interactive default (launching onboarding on a fresh machine or the TUI otherwise); onboarding is only the explicit `kavrix init` route.

## Concrete `kavrix init` deviations from legacy 0.3.4

The Rust init implements the modern database-container onboarding path only. The following deviations are observable in the current implementation. They are recorded here and, where they affect stored data, in `docs/migration/data-compatibility.md`; none of them is yet an approved permanent compatibility decision unless explicitly stated.

1. **No legacy v2 initialization path.** Legacy produced the version-2 single-vault form when explicit routing flags or non-TTY invocation selected it, and `--legacy` forced it even interactively. Rust `--legacy` fails closed as `UNIMPLEMENTED`; there is no v2 initialization path at all.
2. **Fixed recovery-mandatory frame contract.** Legacy scripted `init` frames were `passphrase, passphrase-confirm` plus the `recovery-passphrase, recovery-passphrase-confirm` pair only when `--recovery-file` was supplied. Rust always requires exactly four frames (both passphrases and both confirmations) because recovery-kit creation is mandatory, and exactly five frames for MongoDB with the `mongodb-url` frame first, additionally requiring `--database-url-stdin` as the explicit opt-in for that channel.
3. **Interactive `--json` semantics.** Legacy `--json` meant fully non-interactive scripted init that skips all prompts and requires stdin frames. Rust `--json` on a terminal remains guided and emits the machine success document after completion; machine/framed mode is selected by `--non-interactive` or by `--json` with piped non-terminal stdin.
4. **No full-screen TUI.** Legacy bare interactive TTY init launched the Ink full-screen onboarding (or the four-step classic flow under `--no-tui`). Rust has no full-screen TUI; interactive onboarding is always the line-guided seven-step flow. `--no-tui`, `--ascii`, `--no-splash`, and `--no-mouse` are accepted as compatibility flags but do not materially alter behavior beyond ASCII/plain rendering.
5. **Machine output shape.** Legacy `--json` output was a `kind: "legacy-v2"` object or database-container metadata. Rust emits one compact JSON document with `status`, `profileId`, `databaseId`, `vaultId`, `storageType`, `storageLocation`, `keyFile`, `recoveryFile`, `recoveryReady`, and a `verification` object; there is no `kind` discriminator field.
6. **Default artifact locations.** Legacy blank destinations resolved under `~/.kavrix`. Rust resolves platform-specific defaults (for example `~/Library/Application Support/Kavrix` on macOS, XDG data home on Linux) when destinations are not supplied.
7. **No `config.toml` onboarding artifact.** Legacy wrote a write-only non-secret `config.toml` reference under `~/.kavrix`. Rust does not write it; dropping it as a required artifact is consistent with `docs/migration/data-compatibility.md`, while the treatment of pre-existing legacy files remains unresolved decision register item 5 (`docs/adr/README.md`).
8. **`--vault` reinterpreted as a display name.** Legacy `--vault <id>` (default `default`) selected an opaque vault identifier. Rust generates vault identifiers service-side and maps an explicitly supplied `--vault` to the first vault's display-name input, rejecting combination with `--vault-name`. This is an adapter compatibility assumption, not approved semantic parity.
9. **MongoDB collection flags.** Legacy exposed one `--collection` flag (default `kavrix_vaults`). Rust uses separate database/vault collection names (defaults `kavrix_databases`/`kavrix_vaults`, matching the legacy storage layout), exposes them only through hidden advanced flags `--database-collection`/`--vault-collection`, treats an explicitly supplied legacy `--collection` as the vault collection, and rejects combining `--collection` with `--vault-collection`.
10. **Profile registry artifact.** Legacy maintained `datastore-profiles.json` (schema version 1 readable, mutations publishing version 2, up to 64 profiles). Rust writes `profiles.json` with its own version-2 schema (`version`/`current`/`profiles` with `id`, `keyFile`, `datastore`, storage fields, optional `databaseId`/`defaultVaultId`, up to 256 profiles). Byte compatibility is not claimed and no legacy registry fixture evidence exists; see `docs/migration/data-compatibility.md`.
11. **`--datastore` spelling.** Rust additionally accepts `local` as a spelling of the local encrypted container alongside legacy `file` and `mongodb`.


## Hidden `destroy` implementation and intentional modern deviations

Hidden `kavrix destroy` is no longer a fail-closed scaffold for the modern Rust database-container path. The implemented scope is deliberately narrower and different from legacy 0.3.4 v2 destruction:

- **Storage support:** authenticated local file-backed database containers only. MongoDB destruction is rejected as unsupported rather than deleting local keys while leaving server-side ciphertext behind.
- **Scope:** the entire encrypted database container and every vault in it, the owner key file, revision anchors, cooperating lock artifacts, the selected profile registration, automatically discoverable standard recovery kits next to the owner key, and repeatable explicit `--artifact` key/share/recovery files validated as bound to the same database. Adjacent `.database-anchor` files are included only for validated artifacts. Arbitrary paths, malformed artifacts, artifacts bound to another database, or missing custom recovery kits fail closed before deletion.
- **Confirmation:** the modern confirmations are exactly `DESTROY <databaseId>` and `DELETE REVISION <revision>`. This intentionally deviates from legacy `DESTROY <vaultId>` plus `DELETE REVISION <rev> <12-char-challenge>` because the modern operation destroys a database container, not one legacy v2 vault, and the current protected-stdin reader consumes all frames before a per-run challenge could be printed. The two confirmations remain byte-exact and are revalidated inside the serialized destruction critical section.
- **Profile cleanup:** the selected profile is removed from `profiles.json`; when no profiles remain, the registry file, registry lock artifact, and now-empty configuration directory are removed. If other profiles remain, their registry is preserved and the current-profile selection is cleared rather than silently selecting another profile.
- **In-memory authority:** the shared service clears its unlocked owner/database key state after a destruction attempt invalidates the database, including partial cleanup failure after deletion begins.
- **Routing:** storage routing comes from the selected profile. Legacy direct database/key/vault/session/MongoDB routing flags are not accepted on the modern hidden route; use `--profile`/`--config-dir` and explicit `--artifact` scope instead.
- **Non-interactive frames:** with `--passphrase-stdin --confirmation-stdin`, frames are `passphrase`, `DESTROY <databaseId>`, `DELETE REVISION <revision>` for file-backed storage. Interactive terminal use first prints a secret-free destruction preview and then prompts for the two exact confirmations.

This is **not** legacy v2 byte/behavior parity: it does not implement the legacy per-run challenge, does not destroy MongoDB collections, and does not preserve the legacy JSON output shape. It is a Rust-native intentional deviation for modern multi-vault database containers. Black-box evidence currently exists only on macOS for file-backed fixtures; cross-platform and MongoDB behavior remain non-evidence/unsupported.


## Simplified credential surface (Rust credential-engine wiring)

The credential routes below are now backed by the shared `CredentialService` instead of the fail-closed `UNIMPLEMENTED` delegate. New routes are simplified additions dispatching to the same operations as their legacy equivalents.

| Route | Backing operation | Compatibility disposition |
| --- | --- | --- |
| `add` | `credential_create` / `field_update` (`--overwrite`) | Adapter preserve; adds `--template`, `--values-stdin`, `--description`, `--tag` |
| `get` | `credential_show` + `field_reveal` (`--reveal`) | Adapter preserve |
| `ls` | `credential_list` | Adapter preserve |
| `list` | `credential_list` | Simplified addition of `ls` |
| `view` | `vault_status` + `credential_list` | Internal only (hidden); now functional |
| `has` | `credential_duplicate_name_report` | Internal only (hidden); now functional |
| `mv` | `credential_rename` | Adapter preserve |
| `rm` | `credential_remove` | Adapter preserve; adds `--yes` for non-interactive confirmation |
| `remove` | `credential_remove` | Simplified addition of `rm` |
| `edit` | `credential_update` | Simplified addition |
| `credential create|list|show|edit|rename|duplicate|remove` | matching credential operations | Simplified addition |
| `credential field add|list|get|edit|remove` | field operations | Simplified addition |
| `template list|show|validate` | `template_list`/`template_show`/`template_validate` | Simplified addition |
| `template create|edit|duplicate|remove` | typed `UnsupportedTemplatePersistence` | Honest typed unsupported (exit 1), not fake success |
| `vault list|status` | `vault_list`/`status` | Internal only (hidden); now functional, requires unlock |
| `item create|list|show|rename|remove` | structured `CredentialReference` adapters | Adapter preserve; `--service` resolves to a built-in template |
| `field set|list|get|remove` | structured field operations | Adapter preserve |

### Recorded deviations

1. **Passphrase input.** Non-interactive invocation requires `--passphrase-stdin` (first protected stdin frame). Interactive TTY falls back to a masked `dialoguer` prompt. There is no environment-variable or argv secret channel.
2. **Stdin frame order.** Frames are consumed in exactly this order: passphrase (`--passphrase-stdin`), MongoDB URI (`--database-url-stdin`), then command stdin options in spec order. This differs from `init`, which puts the MongoDB URL first.
3. **Routing flags.** `--session`, `--data-file`, `--key-file`, `--database`, `--collection`, and explicit non-file `--datastore` overrides fail closed with a usage error; storage routing comes from the datastore profile (`--profile`, `--config-dir`, `--profile-config-dir`). `--vault <id>` is honored only when explicitly supplied.
4. **Confirmation.** `rm`/`remove`/`credential remove` and `field remove` require `--yes`/`--confirm` non-interactively, or an interactive decline/accept prompt on a TTY; declining exits `CONFIRMATION_REQUIRED` (17).
5. **`credential duplicate`** requires `--authorized`; otherwise `AUTHORIZATION_DENIED` (12).
6. **`credential field get --copy`** fails typed-unsupported when no OS clipboard adapter is composed.
7. **`credential field edit --label`** fails with a usage error; the engine does not support field relabeling.
8. **Deferred routes.** `context *`, `service *`, and `stats` continue to return `UNIMPLEMENTED`; they belong to different features. `item history list|show|restore` are now wired to the authenticated history service.
9. **Note-route shape deviation.** The implemented secure-note routes (`note create|list|show|edit|rename|pin|unpin|remove`) are simplified additions whose positional semantics (note title/id references, `--credential` scoping) differ from legacy `note list|add|show|remove <item> --context … --service …`. The legacy-shaped `note add` adapter parses legacy-like arguments but still delegates to the fail-closed `UNIMPLEMENTED` path — it does not silently misroute. Legacy item-embedded notes remain opaque preserved data and are not projected into the unified note surface.
10. **Note content input.** Note content enters only through `--content-stdin`/`--content-stdin-base64` protected frames appended after the standard frames; both flags together are a usage error. Content is never accepted as argv, matching the secret-input rules.
11. **Organization and migration additions.** `folder create|list|tree|show|rename|edit|move|remove`, `tag create|list|show|rename|edit|assign|unassign|merge|remove`, `credential move`, the organization-aware `credential list` filters, and `migrate preview|apply` are new simplified routes with no legacy equivalent; they are documented in `docs/cli/cli-commands.md` and `docs/migration/organization-migration.md`. `mv` remains rename-only — it is not folder movement.

## Security and key-management surface (implemented subset)

The following routes are now backed by shared `KeyService`/`SecurityService` rather than fail-closed adapters:

| Route | Behavior/disposition |
| --- | --- |
| `key status` / `key verify` | Structural redacted status and full authenticated owner-key/database/catalog/vault/anchor verification. |
| `key change-passphrase` | Rewraps the v1 owner key only; output explicitly states `passphrase-rewrap-not-key-rotation`. |
| `key copy` | Creates a verified protected owner-key copy; overwrite requires explicit intent and the copy remains same whole-database authority. |
| `key rewrap` / `key share` | Hidden compatibility aliases/adapters for the same rewrap and share-key service operations. |
| `auth status` / `auth verify` / `auth change-passphrase` / `auth recover` | Public simplified lifecycle routes over the same `KeyService` operations. `auth recover` performs recovery-authenticated owner-key replacement in place. |
| `recovery use` | Hidden compatibility route for recovery-authenticated owner-key replacement. Unsupported legacy output, overwrite, vault, and direct datastore-routing flags fail closed instead of being silently honored. |
| `db key create` | Creates a verified v2 whole-database share key with one-time bootstrap material. |
| `security crypto` / `security status` / `security inspect` | Secret-free fixed-suite and structural inspection; no authentication claim. |
| `security verify` / `security integrity` | Authenticated verification through the same key/database verification engine. |

Recorded constraints: passphrases and MongoDB URIs are never argv or environment input; non-interactive input uses documented protected stdin frames while interactive input uses masked prompts. Remote routing is selected by profile/key-file options rather than inventing a separate key-service security model. These implementations are Rust-native behavior based on reviewed legacy formats, but byte-level CLI output compatibility and complete legacy `cvk1_`/`cvr1_` vector parity remain unresolved.
