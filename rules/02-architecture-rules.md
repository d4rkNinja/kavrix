# Rule 02 — Architecture rules

## Single-package modular monolith

- Exactly one Cargo package for Kavrix's Rust implementation.
- Exactly one committed lockfile for that package.
- Exactly two user-facing executable targets approved by ADR 0010: the console CLI/TUI `kavrix` and the windowed desktop `kavrix-desktop`, both thin entry points over the same engine.
- No internal Cargo workspace and no internal Kavrix crates.
- No separate CLI backend, desktop backend, engine executable, daemon executable, or duplicated security engine.
- A library target inside the same package is allowed for testability and Tauri integration.
- React `package.json` files are frontend dependency manifests only, never a second application engine.

The current approved implementation layout is the root package at `Cargo.toml` with sources under `src/`. Tauri's usual `src-tauri` layout is an unresolved integration-layout decision tracked in ADR 0006. Do not create a second Rust package to force the recommended directory shape.

## Dependency direction

The architectural dependency direction is acyclic:

1. `core` — lifecycle, contracts, errors, fundamental types.
2. `shared` — business-independent validation, serialization, formatting, time, identifiers, paths.
3. `security` — secret containers, redaction, authorization vocabulary, identity primitives.
4. `modules` — feature business rules and reusable application services.
5. `config` — non-secret configuration schema, validation, precedence.
6. `infrastructure` — crypto, storage, filesystem, locking, process, keychain, IPC, platform adapters.
7. `presentation` — terminal/TUI/desktop rendering, prompts, output envelopes.
8. `commands` — CLI command argument mapping and output adaptation.
9. `cli` — centralized parsing, dispatch, exit-code mapping.
10. `bootstrap` — the only composition root wiring concrete implementations.

Business modules must not depend outward on concrete adapters. Interfaces must not implement business rules. `bootstrap` is the only place allowed to wire concrete infrastructure into services.

## Command-per-folder architecture

Every executable CLI command or executable subcommand owns a dedicated folder matching its route. Handlers are adapters that only:

1. parse already centralized arguments into typed request values;
2. collect interface-specific input through approved input boundaries;
3. invoke the owning application service;
4. map typed outcomes to presentation;
5. return correct exit semantics.

They must not open storage, evaluate authorization, perform cryptography, spawn secret-bearing children, mutate global state, or duplicate validation.

## Service reuse

CLI, TUI, desktop IPC, backup, recovery, agent, and future interfaces call the same application services. Never create one credential service per interface. Traits are for genuine substitution boundaries, not speculative inheritance emulation.

## State and concurrency

A process-local `Arc`, `Mutex`, or Tauri state object does not coordinate separate CLI/TUI/desktop operating-system processes. Persistence is authoritative. Use cross-process locking, exact revisions/transactions, fresh authorization evaluation, bounded authenticated caching, invalidation, and reconciliation after incomplete operations.

If a broker is required, launch it through the same `kavrix` executable using an internal execution mode. Do not introduce a permanent daemon to compensate for incorrect storage design.

## No speculative structure

Do not create empty modules, placeholder files, fake security operations, or features that falsely report success. Every directory and module must have a real responsibility tied to a feature specification or contract.
