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
| hidden `frames` | stdin-frame introspection | Preserve; currently the only meaningfully implemented Rust workflow |

## Simplified command approval rule

The simplified commands in `docs/contracts/cli-commands.md` are not final executable compatibility commitments. Before implementation each one must name its backing operation ID from `docs/contracts/application-operations.md`, its legacy equivalent or enhancement classification, argument mapping, output differences, authorization equivalence, tests, and documentation updates. A simplified command and its advanced equivalent must dispatch to the same application operation.

## Current known gaps/deviations

1. Rust unknown-command error currently uses clap wording `error: unrecognized subcommand '…'` instead of legacy `error: unknown command '…'`.
2. All non-frames feature workflows fail closed as `UNIMPLEMENTED`; parsing is not parity.
3. `--version` reports Rust package version, not legacy compatibility version.
4. No aliases exist; adding aliases is a deliberate surface change.
5. Bare interactive TUI/onboarding is not implemented.

