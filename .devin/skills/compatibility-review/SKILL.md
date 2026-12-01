---
name: compatibility-review
description: Verify legacy CLI behavior, stored data formats, and migration safety.
---

# Compatibility Review skill

## Purpose

Verify legacy CLI behavior, stored data formats, and migration safety.

## Activation conditions

Use whenever touching command contracts, schemas, crypto formats, key/recovery files, storage, import/export, backup, migration, firewall state, output, stdin, or exit behavior.

## Required inputs

Pinned legacy commit/version, target change, relevant fixtures, proposed compatibility class or deviation, and current Rust behavior.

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

1. Read the legacy inventory, command inventory, data compatibility, feature parity, credential migration plan, cryptographic formats, and relevant legacy source/tests.
2. Identify whether the target behavior is exact preserve, adapter preserve, simplified addition, intentional deviation, deprecated/replaced, internal-only, or planned enhancement.
3. Compare route, arguments, hidden visibility, aliases, stdin frame order/bounds, prompt behavior, output bytes/JSON shape, error text/envelope, and exit codes against legacy evidence.
4. Compare stored/transferred bytes, schemas, canonical serialization, encryption envelopes, AAD/domain strings, key file grammar, checksums, version markers, identity bindings, and rollback anchors.
5. Use synthetic fixtures. Cover positive read/write, wrong key/passphrase, malformed/truncated input, tamper/context swap, rollback/fork, conflict, overwrite, migration dry-run/apply, and restore behavior.
6. Check identity preservation for credentials/fields/policies/grants/history. Ambiguous names or paths must fail closed rather than silently rebind.
7. Document intentional deviations in command/data compatibility and feature parity. Do not silently accept implementation accidents as product decisions.
8. State exactly what remains unverified because fixtures, legacy binary behavior, MongoDB, platform, or migration evidence is missing.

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

Compatibility verdict, fixture/test evidence, deviation entries, migration risks, and unresolved ambiguities. Verification requires real fixture or boundary evidence where claimed.

## Failure handling

If required evidence, authority, platform access, or a dependency is missing, mark the task blocked and report exactly what is missing. Do not weaken tests, validation, cryptographic parameters, permissions, schemas, resource bounds, authorization, or assertions merely to pass a gate.

## Completion criteria

The work is complete only when required outputs exist, validation evidence is recorded with its limits, documentation/status/matrix updates are complete, and a handoff using `.devin/agents/handoffs/task-handoff.md` can be produced.
