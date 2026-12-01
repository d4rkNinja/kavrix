---
name: repository-audit
description: Inventory implementation truth before changing or planning work.
---

# Repository Audit skill

## Purpose

Inventory implementation truth before changing or planning work.

## Activation conditions

Use when auditing the repository, preparing migration plans, checking implementation status, resolving documentation contradictions, or establishing compatibility evidence.

## Required inputs

Legacy commit/branch or target tree, audit scope, specific evidence questions, and any suspected contradictions.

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

1. Confirm the exact source baseline: branch, commit, package version, working-tree state, and whether pre-existing uncommitted work must be preserved.
2. Map repository topology and evidence locations before interpreting behavior: application entry points, command registration, schemas, crypto, storage, key files, process runner, interfaces, tests, docs, scripts, and CI.
3. Mechanically inventory commands, routes, flags, hidden routes, stdin frames, output contracts, exit behavior, and aliases. Do not rely on prose documentation when tests or implementation are available.
4. Inspect data formats and cryptographic behavior from implementation and tests, including exact strings, byte sizes, file grammar, serialization, versioning, and error behavior.
5. Inspect tests to determine what evidence actually exists and what it does not prove; count or classify tests mechanically when used in documentation.
6. Compare legacy behavior with current Rust implementation behavior, distinguishing parser/scaffold evidence from real workflow evidence.
7. Classify every capability as legacy shipped, legacy internal, legacy documented-only, Rust scaffolded, Rust implemented, Rust verified, planned enhancement, deferred, deprecated, or blocked.
8. Record contradictions, migration risks, duplicated logic, confusing workflows, missing evidence, and unresolved decisions with exact file/commit references.
9. Update the owning inventory/matrix documents or produce an audit report; do not modify implementation during an audit-only task.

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

Use smoke commands only when they are read-only or isolated. Document exact commands and exit codes when runtime behavior is evidence.

## Required outputs

A precise inventory, correction list, risk register, unresolved-decision list, and exact evidence references. Claims must identify generation and interface. No implementation changes are required for an audit-only skill run.

## Failure handling

If required evidence, authority, platform access, or a dependency is missing, mark the task blocked and report exactly what is missing. Do not weaken tests, validation, cryptographic parameters, permissions, schemas, resource bounds, authorization, or assertions merely to pass a gate.

## Completion criteria

The work is complete only when required outputs exist, validation evidence is recorded with its limits, documentation/status/matrix updates are complete, and a handoff using `.devin/agents/handoffs/task-handoff.md` can be produced.
