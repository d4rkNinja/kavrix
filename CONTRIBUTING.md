# Contributing to Kavrix

Kavrix is a security product with documentation-driven, evidence-bound development. Read `AGENTS.md` before changing anything. It is the required entry point to the engineering operating system.

## Required reading order

1. `AGENTS.md`
2. `rules/00-source-of-truth.md`
3. Numbered rules relevant to the change in `rules/`
4. Relevant feature specification in `docs/features/`
5. Relevant contracts in `docs/contracts/`
6. Relevant migration/security/ADR documents
7. Applicable skill in `.factory/skills/<skill-name>/SKILL.md`
8. Assigned role/pipeline in `.factory/droids/` when working in an agent workflow

Canonical Factory skills and droid roles live in `.factory/skills/` and `.factory/droids/`; do not duplicate them at the repository root.

## Development pipeline

Feature work follows `.factory/pipelines/feature-development.md`:

1. discovery and reuse search;
2. contract planning;
3. shared service implementation;
4. service validation;
5. interface integration;
6. independent review;
7. validation;
8. documentation and completion.

Do not begin by implementing duplicate business logic in CLI, TUI, desktop, tests, or interface adapters. One application service owns each business operation.

## Verification

Use the narrowest relevant tests while iterating. Before claiming completion, run the applicable repository gates:

```sh
scripts/verify-foundation.sh
```

or, individually:

```sh
cargo fmt --all -- --check
cargo check --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release
python3 -B scripts/check-module-boundaries.py
python3 -B scripts/check-docs.py
npm --prefix desktop/frontend ci
npm --prefix desktop/frontend run typecheck
npm --prefix desktop/frontend run lint
npm --prefix desktop/frontend run test
npm --prefix desktop/frontend run build
cargo audit --file Cargo.lock
cargo deny --locked check all
```

Missing tools or missing evidence are failed gates, not reasons to remove the gate. Platform, MongoDB, keychain, migration, packaging, and security claims require boundary-appropriate evidence.

## Documentation obligations

Update the following in the same change when applicable:

- feature specification and feature ID status;
- application/interface contracts;
- CLI compatibility matrix;
- data compatibility/migration notes;
- feature traceability/interface parity matrices;
- ADR or unresolved-decision register;
- validation evidence and evidence limits.

Never document unimplemented behavior as operational. Never mark a security feature verified merely because it compiles.

## Git and release restrictions

Do not push, tag, publish, create releases, or alter legacy migration evidence without explicit maintainer authorization. Do not commit secrets, real credentials, production database dumps, key files, broker tokens, or user vault data.
