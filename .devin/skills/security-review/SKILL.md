---
name: security-review
description: Review cryptography, secret exposure, authorization, trust boundaries, and failure behavior.
---

# Security Review skill

## Purpose

Review cryptography, secret exposure, authorization, trust boundaries, and failure behavior.

## Activation conditions

Use before marking security-sensitive work implemented or verified, after meaningful security changes, before release, and whenever a trust boundary changes.

## Required inputs

Implementation diff or design, feature/security requirements, threat model, trust boundaries, invariants, test evidence, data/crypto formats, and platform scope.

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

1. Read security invariants, threat model, trust boundaries, feature security requirements, cryptographic format documentation, authorization model, and secret lifecycle rules.
2. Trace every plaintext secret from input through memory, cryptography, storage, authorization, release, child process/IPC/webview/output, audit, and destruction.
3. Verify authorization occurs before decryption, reveal, injection, or spawn, and that explicit deny, expiry, revocation, exhaustion, ambiguity, and malformed authority fail closed.
4. Review command, IPC, webview, broker, terminal, filesystem, keychain, storage, network, child-process, supply-chain, and update trust boundaries relevant to the change.
5. Inspect error behavior for authentication/validation oracles, secret leakage, partial success, unsafe fallback, and misleading status.
6. Review cryptographic implementation for exact compatibility, reviewed primitives, correct AAD/domain separation, versioning, key ownership, nonce/tag sizes, canonical serialization, and rollback/replay behavior.
7. Evaluate resource bounds, concurrency, cancellation, cleanup, memory hygiene, redaction, audit sanitization, and plaintext-canary coverage.
8. Verify tests correspond to real claimed boundaries; identify mocks or same-platform evidence that do not prove external/platform behavior.
9. Write findings ordered by severity with exact file/evidence references, required fixes, residual risk, and explicit non-claims.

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

Run targeted security/regression tests where available. Do not claim a boundary is verified from unit doubles alone.

## Required outputs

A security review report with severity-ranked findings, evidence, required remediation, residual risk, and verification recommendation. Critical/high findings block verification and release.

## Failure handling

If required evidence, authority, platform access, or a dependency is missing, mark the task blocked and report exactly what is missing. Do not weaken tests, validation, cryptographic parameters, permissions, schemas, resource bounds, authorization, or assertions merely to pass a gate.

## Completion criteria

The work is complete only when required outputs exist, validation evidence is recorded with its limits, documentation/status/matrix updates are complete, and a handoff using `.devin/agents/handoffs/task-handoff.md` can be produced.
