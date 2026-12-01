---
name: release-validation
description: Validate native builds, package integrity, dependency security, platform compatibility, update authenticity, and release evidence.
---

# Release Validation skill

## Purpose

Validate native builds, package integrity, dependency security, platform compatibility, update authenticity, and release evidence.

## Activation conditions

Use before any release claim, tag, publish, artifact upload, packaging validation, or production-readiness statement.

## Required inputs

Release candidate/commit, intended scope, platform matrix, artifacts, migration impact, feature statuses, and explicit release authorization.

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

1. Read release rules, release process, feature catalog, security invariants, migration matrices, dependency policy, and platform/security evidence.
2. Confirm explicit user/maintainer authorization for release activity. Do not push, tag, publish, or upload artifacts without it.
3. Run all repository gates: formatting, check, clippy, tests, release build, module boundaries, audit, deny, and feature-specific suites.
4. Validate compatibility fixtures, migration/rollback evidence, CLI contract matrix, real MongoDB transaction evidence where claimed, native keychain evidence where claimed, and real Windows/macOS/Linux evidence for platform claims.
5. Inspect artifacts for secrets, user vaults, private keys, protected fixtures, logs, caches, environment files, machine-specific state, and unintended files.
6. Validate package integrity, hashes, provenance, update authenticity, rollback protection, installation behavior, and native distribution constraints.
7. Review unresolved decisions, known limitations, intentional compatibility deviations, security findings, performance results, and documentation accuracy.
8. Produce a release evidence report distinguishing verified, implemented-but-unverified, planned, deferred, deprecated, and blocked capabilities.
9. If any required evidence is missing, block the release claim precisely rather than narrowing the claim silently.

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

Release-ready or blocked verdict, evidence matrix, artifact inspection results, platform matrix, unresolved limitations, and explicit release notes input. Never publish as a side effect of validation.

## Failure handling

If required evidence, authority, platform access, or a dependency is missing, mark the task blocked and report exactly what is missing. Do not weaken tests, validation, cryptographic parameters, permissions, schemas, resource bounds, authorization, or assertions merely to pass a gate.

## Completion criteria

The work is complete only when required outputs exist, validation evidence is recorded with its limits, documentation/status/matrix updates are complete, and a handoff using `.devin/agents/handoffs/task-handoff.md` can be produced.
