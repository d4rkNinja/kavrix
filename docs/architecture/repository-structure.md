# Repository structure

The approved target repository organization is documentation/rules/Factory agent operations plus one root Rust package. The current implementation uses `src/` at the repository root, not a nested `src-tauri` package.

```text
kavrix/
├── AGENTS.md
├── README.md
├── SECURITY.md
├── CONTRIBUTING.md
├── docs/                 # product/features/architecture/contracts/security/migration/engineering/adr
├── rules/                # binding engineering rules
├── .factory/skills/      # canonical reusable agent skills
├── .factory/droids/      # canonical droid roles
├── .factory/pipelines/   # canonical feature/incident pipelines
├── .factory/handoffs/    # substantive handoff evidence
├── .factory/checklists/  # orchestrator and independent-review checklists
├── desktop/frontend/     # approved React/TypeScript presentation assets
├── src/                  # one Rust modular monolith
├── scripts/              # verification and maintenance scripts
├── packaging/            # future native packaging assets
└── .github/              # review/CI governance
```

ADR 0007 approves React/TypeScript frontend assets in `desktop/frontend/`; they must remain presentation assets, not a second business engine. Tauri runtime integration remains governed by ADR 0006. Tauri metadata may live in a directory such as `src-tauri/` without becoming a second Cargo package if the spike validates that layout; otherwise the ADR must record the chosen alternative.

## Harness registration

`.factory/skills/` and `.factory/droids/` are the canonical engineering artifacts and the active Factory harness location, with pipelines, handoffs, and checklists under `.factory/pipelines/`, `.factory/handoffs/`, and `.factory/checklists/`. Do not recreate duplicate root-level `skills/` or `agents/` directories.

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
| React frontend assets | `desktop/frontend/` under ADR 0007 |
