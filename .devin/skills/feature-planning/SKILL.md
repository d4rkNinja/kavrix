---
name: feature-planning
description: Convert approved requirements into implementable contracts, tasks, and acceptance criteria.
---

# Feature Planning skill

## Purpose

Convert approved requirements into implementable contracts, tasks, and acceptance criteria.

## Activation conditions

Use before implementing any feature, enhancement, migration workflow, interface integration, or compatibility deviation.

## Required inputs

Feature IDs, approved user journey, existing implementation evidence, compatibility constraints, security requirements, dependencies, and target interfaces.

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

1. Read the source-of-truth hierarchy, feature specification, security requirements, migration matrices, application operation registry, and current implementation for the owning module.
2. Confirm the exact feature IDs and operation IDs. If no suitable operation exists, propose one and update the contract registry before implementation.
3. Perform the service-reuse search and identify the single owning service, existing types, infrastructure ports, and legacy compatibility evidence.
4. Define typed request/response contracts, validation rules, identity-resolution behavior, authorization requirements, error codes, transaction/locking boundaries, audit events, cancellation behavior, and resource bounds.
5. Define interface availability and parity exceptions for CLI, TUI, and desktop. Do not plan independent business logic per interface.
6. Define migration/compatibility impact, including fixtures, byte formats, command behavior, data transformation, rollback behavior, and intentional deviations.
7. Break work into ordered tasks: shared service first, service validation second, interface adapters third, independent review fourth, documentation last.
8. Write acceptance criteria and boundary-appropriate test scenarios, including negative, security, concurrency, compatibility, and evidence-limit requirements.
9. Submit the plan for orchestrator review before modifying shared contracts or foundational files.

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

An implementation plan with feature/operation IDs, owning service, typed contracts, task ordering, acceptance criteria, test requirements, compatibility impact, and unresolved decisions. No production implementation is required in this skill.

## Failure handling

If required evidence, authority, platform access, or a dependency is missing, mark the task blocked and report exactly what is missing. Do not weaken tests, validation, cryptographic parameters, permissions, schemas, resource bounds, authorization, or assertions merely to pass a gate.

## Completion criteria

The work is complete only when required outputs exist, validation evidence is recorded with its limits, documentation/status/matrix updates are complete, and a handoff using `.devin/agents/handoffs/task-handoff.md` can be produced.
