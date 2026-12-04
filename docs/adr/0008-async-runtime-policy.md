# ADR 0008 — Async runtime policy

**Status:** accepted with narrow integration boundaries

## Context

Kavrix is intentionally synchronous-first to minimize startup work, hidden concurrency, dependency surface, and interface divergence. Two concrete integrations have runtime pressure in opposite directions:

- the official MongoDB Rust driver is async-first but also exposes a supported synchronous facade;
- Tauri v2 owns a Tokio-based application runtime internally for GUI/IPC operation.

The unresolved decision register therefore asked whether Tokio or another async runtime may be introduced.

## Decision

Kavrix does not adopt a general application-wide async/await architecture. Business services, feature modules, CLI orchestration, filesystem operations, cryptography, and profile-registry logic remain synchronous.

The official MongoDB dependency may use its supported `sync` facade inside the MongoDB storage adapter. Any executor internal to that officially supported facade is an implementation detail of the storage boundary and must not leak into business service signatures.

Tauri may own and drive its documented internal runtime when the desktop shell is launched. Tauri command adapters must move blocking onboarding work to the runtime's blocking executor or another explicit bounded blocking boundary. They must not block the UI/event loop and must not make the CLI depend on a running GUI runtime.

## Constraints

- No feature module may expose `async` business APIs merely because a driver is async.
- No hidden global executor may be created inside business logic.
- The CLI remains synchronous and must not require Tauri or a GUI event loop.
- Cancellation and locking semantics must remain explicit; spawning work does not bypass initialization locks or publication-boundary rules.
- Any future additional async dependency requires a separate dependency-policy review and exact-version lockfile evidence.

## Consequences

The root package can compile MongoDB and Tauri integrations without converting the modular monolith to async Rust. Blocking work is isolated at infrastructure/interface boundaries. Interface parity remains defined by synchronous shared service contracts.
