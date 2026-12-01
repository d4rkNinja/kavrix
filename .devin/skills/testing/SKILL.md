---
name: testing
description: Create meaningful boundary-appropriate unit, integration, contract, security, regression, migration, and platform tests.
---

# Testing skill

## Purpose

Create meaningful boundary-appropriate unit, integration, contract, security, regression, migration, and platform tests.

## Activation conditions

Use for every implementation, bug fix, migration, security-sensitive change, release candidate, and documentation claim requiring evidence.

## Required inputs

Feature/operation IDs, acceptance criteria, risk areas, existing test infrastructure, fixtures, platform constraints, and evidence limits.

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

1. Read testing rules, testing strategy, feature acceptance criteria, security requirements, compatibility requirements, and existing test patterns.
2. Select test categories appropriate to the claim: domain, service, cryptographic vector, legacy compatibility, storage, MongoDB transaction, authorization, concurrency, broker, session, rollback, CLI, Tauri IPC, React contract, TUI interaction, migration, backup/recovery, platform, or performance.
3. Use synthetic secrets, isolated temporary storage, disposable databases, fake home directories, and controlled environment. Never use real user credentials or production data.
4. Design positive tests plus negative tests for malformed input, wrong keys/passphrases, tamper/context swaps, rollback/fork, ambiguity, conflicts, cancellation, expiry/revocation/exhaustion, oversized input/output, and authorization denial.
5. Add plaintext-canary, redaction, control-injection, audit-sanitization, and secret-input-boundary tests where secret exposure is possible.
6. For interface equivalence, assert same business outcome and authorization decision across applicable interfaces, not identical presentation.
7. Run tests at the real boundary when claiming external behavior. For `desktop/frontend/`, run the package lint/typecheck/test/build gates when they exist. Record mocks as design evidence only and state what they do not prove.
8. If a test fails, diagnose root cause. Do not weaken validation, fixtures, cryptographic parameters, permissions, schema checks, resource bounds, or assertions merely to pass.
9. Update validation evidence with commands, results, platforms, and evidence limits.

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

A test plan and/or implementation, executed results, failure analysis, evidence limits, and updated feature verification status.

## Failure handling

If required evidence, authority, platform access, or a dependency is missing, mark the task blocked and report exactly what is missing. Do not weaken tests, validation, cryptographic parameters, permissions, schemas, resource bounds, authorization, or assertions merely to pass a gate.

## Completion criteria

The work is complete only when required outputs exist, validation evidence is recorded with its limits, documentation/status/matrix updates are complete, and a handoff using `.devin/agents/handoffs/task-handoff.md` can be produced.
