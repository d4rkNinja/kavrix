---
name: service-reuse
description: Prevent duplicated business logic across modules and interfaces.
---

# Service Reuse skill

## Purpose

Prevent duplicated business logic across modules and interfaces.

## Activation conditions

Use before adding any workflow, validation, cryptography, persistence, authorization, audit, redaction, filesystem, process, error conversion, or interface adaptation logic.

## Required inputs

Intended behavior, candidate owning module, feature/operation IDs, and known similar workflows or legacy counterparts.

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

1. Search `src/modules/` for equivalent services, domain operations, validation, transactions, and audit behavior.
2. Inspect `core`, `security`, `shared`, and `infrastructure` for existing contracts, ports, types, and adapters.
3. Inspect CLI/TUI/desktop adapters to ensure a proposed “new” operation is not already exposed through another interface or route.
4. Inspect legacy implementation evidence when compatibility applies; distinguish reusable behavior from implementation details that should not be copied.
5. Choose the single owning module/service. Extend an existing service when cohesion is preserved; otherwise justify the boundary in writing.
6. Check whether a trait is genuinely needed for substitution/platform/testability. Do not create speculative interfaces or utility dumping grounds.
7. Document reuse or duplication findings in the implementation plan and handoff, including rejected alternatives.
8. After implementation, verify no second validation/authorization/persistence path was introduced in an interface adapter.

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

A reuse map identifying the single owner, existing contracts/adapters inspected, extension decision, rejected alternatives, and residual duplication risks.

## Failure handling

If required evidence, authority, platform access, or a dependency is missing, mark the task blocked and report exactly what is missing. Do not weaken tests, validation, cryptographic parameters, permissions, schemas, resource bounds, authorization, or assertions merely to pass a gate.

## Completion criteria

The work is complete only when required outputs exist, validation evidence is recorded with its limits, documentation/status/matrix updates are complete, and a handoff using `.devin/agents/handoffs/task-handoff.md` can be produced.
