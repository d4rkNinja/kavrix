---
name: rust-development
description: Implement idiomatic safe Rust within the modular monolith.
---

# Rust Development skill

## Purpose

Implement idiomatic safe Rust within the modular monolith.

## Activation conditions

Use for all Rust implementation, refactoring, service construction, infrastructure adapters, typed contracts, and Rust test changes.

## Required inputs

Approved feature/operation contract, owning module, dependency constraints, relevant legacy evidence, test requirements, and orchestrator scope.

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

1. Read neighboring implementations in the same layer before designing types or control flow; follow established package conventions.
2. Confirm the module-boundary direction and place business rules in `modules`, contracts in the owning contract location, OS/external behavior in `infrastructure`, and wiring only in `bootstrap`.
3. Design cohesive structs/impl blocks with private fields, explicit constructors, narrow visibility, strongly typed identifiers, typed errors, and minimal trait use.
4. Implement validation and authorization in the owning service, not in CLI/TUI/desktop adapters or tests.
5. Handle ownership, borrowing, cloning, allocation, cancellation, conflicts, resource bounds, and partial failure explicitly.
6. Keep secret material in approved zeroizing types where possible and avoid logging, panic messages, errors, or tests that expose it.
7. Write meaningful unit/domain/service tests near the owning module and integration tests at real boundaries where required.
8. Run formatting, compile, lint, tests, and boundary checks; fix root causes rather than suppressing lints or weakening assertions.
9. Update feature status and documentation only according to actual verified behavior.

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

Idiomatic Rust implementation, tests, exact validation evidence, documentation/status updates, and a handoff identifying reuse, security, concurrency, and compatibility impact.

## Failure handling

If required evidence, authority, platform access, or a dependency is missing, mark the task blocked and report exactly what is missing. Do not weaken tests, validation, cryptographic parameters, permissions, schemas, resource bounds, authorization, or assertions merely to pass a gate.

## Completion criteria

The work is complete only when required outputs exist, validation evidence is recorded with its limits, documentation/status/matrix updates are complete, and a handoff using `.devin/agents/handoffs/task-handoff.md` can be produced.
