# Repository structure

The approved target repository organization is documentation/rules/skills/agent operations plus one root Rust package. The current implementation uses `src/` at the repository root, not a nested `src-tauri` package.

```text
kavrix/
├── AGENTS.md
├── README.md
├── SECURITY.md
├── CONTRIBUTING.md
├── docs/                 # product/features/architecture/contracts/security/migration/engineering/adr
├── rules/                # binding engineering rules
├── skills/               # reusable agent skills
├── agents/               # canonical roles, pipelines, handoffs, checklists
├── .devin/               # active-harness adapters referencing canonical skills/roles
├── src/                  # one Rust modular monolith
├── scripts/              # verification and maintenance scripts
├── packaging/            # future native packaging assets
└── .github/              # review/CI governance
```

Future desktop frontend assets may live under `desktop/` only after ADR 0006 resolves frontend tooling and single-package integration. They must remain frontend assets, not a second business engine. Tauri metadata may live in a directory such as `src-tauri/` without becoming a second Cargo package if the spike validates that layout; otherwise the ADR must record the chosen alternative.

## Harness registration

`skills/` and `agents/` are the canonical portable engineering artifacts. `.devin/skills/` and `.devin/agents/` are active-harness registration adapters that point at those canonical files rather than copying them. This avoids two divergent operating systems while making the workflows discoverable to the Devin CLI. Other agent harnesses may require their own thin adapters; never let adapter registration become the source of truth.

## Responsibility rules

- No empty directories or placeholder modules.
- `src/` remains the only Rust application source tree.
- Legacy evidence is read from the pinned `main` branch/snapshots, not copied wholesale into the Rust tree.
- Packaging assets do not create additional production executables.
- Scripts must be deterministic, bounded, and documented.

## Current target mapping

| Product concern | Owning location |
| --- | --- |
| Process entry | `src/main.rs` |
| Composition | `src/bootstrap.rs` |
| CLI parsing/dispatch | `src/cli/` |
| CLI adapters | `src/commands/<route>/` |
| Business services | `src/modules/<feature>/` |
| Core contracts/errors/context | `src/core/` |
| Security primitives/vocabulary | `src/security/` and inward ports |
| Infrastructure adapters | `src/infrastructure/` |
| Presentation | `src/presentation/` |
| Desktop IPC when approved | `src/presentation/desktop/` or ADR-selected equivalent |
| React frontend assets | `desktop/` after ADR 0006 |
