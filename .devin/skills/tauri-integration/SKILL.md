---
name: tauri-integration
description: Expose strongly typed least-privilege Rust operations through Tauri IPC.
---

# Tauri Integration skill

## Purpose

Expose strongly typed least-privilege Rust operations through Tauri IPC.

## Activation conditions

Use only after ADR 0006 approves the desktop implementation layout and the Phase 1 Tauri single-package spike provides required evidence.

## Required inputs

Approved ADR 0006 outcome, operation IDs, desktop command contract, security requirements, packaging constraints, and spike findings.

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

1. Read desktop rules, desktop IPC architecture, desktop security, operation registry, desktop command contract, ADR 0006, and the React frontend tooling scope. A React/scaffolded frontend may exist before integration, but IPC activation still requires the approved Tauri layout and spike evidence.
2. Confirm the single-package layout and do not create a second Rust application engine, production binary, REST API, TypeScript backend, or Electron wrapper. The approved desktop direction is Tauri with a React/TypeScript frontend asset workspace.
3. Register explicit Tauri commands with names mapped to operation IDs and typed request/response contracts.
4. Validate transport shape in Rust, invoke the owning application service, enforce authorization, and map typed errors without leaking internals.
5. Configure least-privilege capabilities, explicit command permissions, trusted local assets, restrictive CSP, restricted navigation, and no arbitrary shell/filesystem access.
6. Design narrow secret-bearing responses. Never broadcast secrets through broad events or persist plaintext in frontend storage/caches/logs/analytics/crash reporting.
7. Implement background execution, cancellation, progress events, shutdown, and nonblocking UI orchestration without weakening business invariants.
8. Validate non-interactive CLI separation, GUI launch behavior, packaging, exit/signal behavior, and platform-specific console behavior.
9. Add IPC security tests and update desktop contract/interface parity evidence.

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

Tauri command bindings, capability/CSP configuration evidence, IPC security tests, packaging/platform evidence, parity updates, and unresolved platform limitations.

## Failure handling

If required evidence, authority, platform access, or a dependency is missing, mark the task blocked and report exactly what is missing. Do not weaken tests, validation, cryptographic parameters, permissions, schemas, resource bounds, authorization, or assertions merely to pass a gate.

## Completion criteria

The work is complete only when required outputs exist, validation evidence is recorded with its limits, documentation/status/matrix updates are complete, and a handoff using `.devin/agents/handoffs/task-handoff.md` can be produced.
