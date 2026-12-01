# Executable command surface

The pinned legacy executable contains 106 executable leaf commands and zero
command aliases. `src/commands/mod.rs::EXECUTABLE_ROUTE_CATALOG` is the active
Rust registration catalog. `docs/migration/command-inventory.md` is the detailed
historical behavioral contract, including options, stdin frames, output, hidden
routes, and edge cases.

The active tree uses nested route folders. Examples:

- `add` -> `src/commands/add/`
- `item history list` -> `src/commands/item/history/list/`
- `db profile add` -> `src/commands/db/profile/add/`
- `backup restore-firewall` -> `src/commands/backup/restore-firewall/`

Non-executing groups such as `policy`, `grant`, `db`, and `item history` are
parser namespaces only. `doctor` is both executable and parent of
`doctor health`.
