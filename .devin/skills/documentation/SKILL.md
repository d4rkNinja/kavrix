---
name: documentation
description: Maintain authoritative feature specifications, contracts, architectural decisions, compatibility matrices, and implementation status.
---

# Documentation skill

## Purpose

Maintain authoritative feature specifications, contracts, architectural decisions, compatibility matrices, and implementation status.

## Activation conditions

Use whenever requirements, architecture, contracts, compatibility, implementation status, validation evidence, or unresolved decisions change.

## Required inputs

Changed behavior, owning documents, feature/operation IDs, evidence, compatibility impact, and validation results.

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

1. Read the source-of-truth hierarchy and identify the owning document for each fact. Do not duplicate long contracts in multiple places.
2. Update the feature specification, application operation/interface contract, feature catalog status, migration/feature parity matrices, traceability matrix, frontend tooling scope, and validation evidence in the same change.
3. Distinguish legacy shipped, legacy internal, legacy documented-only, Rust scaffolded, Rust implemented, Rust verified, planned enhancement, deferred, deprecated, and blocked behavior.
4. Record architectural or irreversible decisions in ADRs and unresolved questions in the decision register. Do not hide conflicts in prose or implementation.
5. Ensure every feature document retains purpose, status, improvements, journeys, rules, entities, contracts, validation, permissions/security, CLI/TUI/desktop interactions, dependencies, edge cases, compatibility, acceptance criteria, and tests.
6. Check command/data compatibility wording against exact legacy evidence; never document scaffolded or planned behavior as operational.
7. Run consistency checks for broken links, missing required files/headings, invalid feature/operation references, duplicate/contradictory status, and unsupported claims.
8. Produce a concise documentation handoff listing exact files, decisions, evidence, and remaining contradictions.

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

Updated authoritative docs, status/matrix changes, decision records, validation evidence, broken-link/consistency results, and explicit remaining gaps.

## Failure handling

If required evidence, authority, platform access, or a dependency is missing, mark the task blocked and report exactly what is missing. Do not weaken tests, validation, cryptographic parameters, permissions, schemas, resource bounds, authorization, or assertions merely to pass a gate.

## Completion criteria

The work is complete only when required outputs exist, validation evidence is recorded with its limits, documentation/status/matrix updates are complete, and a handoff using `.devin/agents/handoffs/task-handoff.md` can be produced.
