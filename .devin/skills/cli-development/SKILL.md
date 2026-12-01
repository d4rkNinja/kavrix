---
name: cli-development
description: Implement stable command-per-folder CLI adapters and compatibility-preserving command behavior.
---

# Cli Development skill

## Purpose

Implement stable command-per-folder CLI adapters and compatibility-preserving command behavior.

## Activation conditions

Use for CLI routes, arguments, help, stdin frames, output, error envelopes, exit behavior, aliases, hidden routes, and command compatibility work.

## Required inputs

Operation ID, application contract, legacy command inventory evidence, compatibility class, target route, input/output requirements, and test fixtures.

## Required documentation

Read these before acting:

1. `AGENTS.md`
2. `rules/00-source-of-truth.md`
3. Numbered rules in `rules/` relevant to the task
4. Relevant feature specifications in `docs/features/`
5. Relevant contracts in `docs/contracts/`
6. Relevant migration, security, architecture, and ADR documents

Do not treat this skill as permission to skip the feature-specific source documents.

## Step-by-step workflow

1. Read `docs/migration/command-inventory.md`, `docs/migration/command-compatibility.md`, `docs/contracts/cli-commands.md`, the operation contract, and relevant feature specification.
2. Classify the route as exact preserve, adapter preserve, simplified addition, intentional deviation, deprecated/replaced, or internal-only before implementation.
3. Add or modify centralized clap parsing only in `src/cli/` and executable route registration only in the command catalog.
4. Create or update the dedicated leaf folder matching the executable route with `args.rs`, `command.rs`, and optional real output adapter files.
5. Map parsed arguments into typed operation requests. Use approved secret input channels only; never accept secrets as ordinary argv or flags.
6. Invoke the owning application service and render its typed outcome. Do not implement validation, persistence, cryptography, authorization, credential lifecycle, grant consumption, audit policy, or process execution in the handler.
7. Preserve exact stdin-frame ordering/bounds, output shape, control sanitization, JSON envelope, hidden visibility, and exit behavior unless an approved deviation exists.
8. Add route/catalog tests plus positive/negative CLI contract tests using synthetic secrets and isolated environments.
9. Update command compatibility documentation, operation mapping, feature status, and evidence limits.

## Architectural rules

Respect the single-package modular monolith, command-per-folder CLI architecture, one-service-per-operation rule, security invariants, evidence-bound status model, and documentation-driven workflow. Do not create empty modules, placeholders, duplicate business services, fake security behavior, or mock-success implementations.

## Validation commands

Use the narrowest relevant checks while iterating. Before completion, run every repository gate applicable to the changed surface:

```sh
cargo fmt --all -- --check
cargo check --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
python3 -B scripts/check-module-boundaries.py
python3 -B scripts/check-docs.py
```



## Required outputs

CLI adapter implementation, contract tests, exact compatibility/deviation notes, documentation updates, and command-level evidence. Include usage error, JSON error, non-interactive, and secret-input negative tests where applicable.

## Failure handling

If required evidence, authority, platform access, or a dependency is missing, mark the task blocked and report exactly what is missing. Do not weaken tests, validation, cryptographic parameters, permissions, schemas, resource bounds, authorization, or assertions merely to pass a gate.

## Completion criteria

The work is complete only when required outputs exist, validation evidence is recorded with its limits, documentation/status/matrix updates are complete, and a handoff using `.devin/agents/handoffs/task-handoff.md` can be produced.
