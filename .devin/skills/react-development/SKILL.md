---
name: react-development
description: Implement accessible React frontend features without duplicating backend rules.
---

# React Development skill

## Purpose

Implement accessible React frontend features without duplicating backend rules.

## Activation conditions

Use for desktop frontend scaffolding and implementation after the React/TypeScript tooling scope is approved. React/TypeScript is limited to frontend assets under `desktop/frontend/`; Tauri IPC integration remains gated by ADR 0006 and the single-package spike.

## Required inputs

Desktop operation contracts, typed DTOs, feature UX requirements, design/accessibility constraints, and IPC evidence.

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

1. Read React frontend rules, desktop command contract, feature specification, interface parity, desktop security requirements, ADR 0006, and the approved frontend tooling scope. For scaffold work, use Vite + React + TypeScript + shadcn/ui inside `desktop/frontend/` without creating a second application engine.
2. Organize implementation by feature using reusable shadcn/ui components, typed contracts, hooks, forms, screens, and a thin service adapter for future `invoke` calls. Do not implement business rules, secret storage, cryptography, authorization, or backend workflow duplication in TypeScript.
3. Implement consistent design tokens, compact professional security UX, keyboard navigation, shortcuts, command palette where appropriate, search, loading/error/empty states, and explicit destructive confirmation.
4. Use masked credential fields, clear permission explanations, guided advanced configuration, and minimal navigation; do not duplicate screens for equivalent operations.
5. Perform convenience validation for UX only. Treat Rust validation/authorization as authoritative and never reimplement business rules in TypeScript.
6. Never persist plaintext secrets in browser storage, persistent state, caches, logs, analytics, crash reports, or development output. Minimize secret-entry lifetime and document webview memory limits.
7. Add typed contract tests and accessible interaction tests. Verify error/loading/authorization-denied states.
8. Update interface parity and desktop evidence; report any operation that cannot be represented safely in the UI.

## Architectural rules

Respect the single-package modular monolith, command-per-folder CLI architecture, one-service-per-operation rule, security invariants, evidence-bound status model, and documentation-driven workflow. Do not create empty modules, placeholders, duplicate business services, fake security behavior, or mock-success implementations.

## Validation commands

Use the narrowest relevant checks while iterating. Before completion, run every repository gate applicable to the changed surface:

```sh
cd desktop/frontend && npm ci && npm run lint && npm run typecheck && npm run test && npm run build
cargo fmt --all -- --check
cargo check --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
python3 -B scripts/check-module-boundaries.py
python3 -B scripts/check-docs.py
```



## Required outputs

React feature implementation, typed contract usage, accessibility/interaction evidence, parity updates, and explicit secret-handling limitations.

## UI standards

Follow `docs/design/` and `docs/engineering/ui-anti-slop-rules.md`
(AS-001..AS-020): shadcn/ui primitives only (no second library), Lucide icons,
semantic tokens, the 4px spacing scale, real loading/empty/error states, no
decorative emoji, no fabricated data, no placeholder interactions, and no
security regression for convenience. Review touched screens with
`docs/engineering/ui-review-checklist.md` and update
`docs/engineering/ui-component-consolidation.md` when component usage changes.

## Failure handling

If required evidence, authority, platform access, or a dependency is missing, mark the task blocked and report exactly what is missing. Do not weaken tests, validation, cryptographic parameters, permissions, schemas, resource bounds, authorization, or assertions merely to pass a gate.

## Completion criteria

The work is complete only when required outputs exist, validation evidence is recorded with its limits, documentation/status/matrix updates are complete, and a handoff using `.devin/agents/handoffs/task-handoff.md` can be produced.
