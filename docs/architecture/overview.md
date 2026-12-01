# Architecture overview

Kavrix is a Rust single-package modular monolith distributed as one `kavrix`
executable. This document is the active architecture overview; older workspace
documents are historical only.

## Layers

1. `core` — lifecycle, invocation contracts, typed errors, identifiers, time,
   service registry, and inward configuration/redaction traits.
2. `shared` — business-independent validation, serialization, formatting,
   paths, identifiers, and duration parsing.
3. `security` — secret containers, redaction policy, authorization vocabulary,
   and constant-time comparisons.
4. `modules` — reusable feature service boundaries for vault, credential,
   profile, policy, grant, session, agent, execution, audit, backup, recovery,
   database, transfer, and utility capabilities.
5. `config` — non-secret configuration snapshots and precedence. Secrets are
   never configuration values.
6. `infrastructure` — ports for cryptography, storage, protected files,
   locking, process execution, keychain, IPC, and platform capabilities.
   Concrete implementations must not fabricate security behavior.
7. `presentation` — terminal sanitization, output envelopes, prompts, and the
   future TUI interface.
8. `commands` — command-owned argument shapes and thin execution adapters.
9. `cli` — centralized parser, leaf-route extraction, dispatch, process error
   rendering, and exit-code mapping.
10. `bootstrap` — invocation-scoped composition root.

## Composition and lifecycle

`bootstrap()` constructs an immutable `AppContext` for one invocation. It wires
feature services explicitly and performs no file, keychain, storage, network,
process, socket, or prompt I/O. There is no global mutable singleton or hidden
service locator. Services receive only the invocation and context exposed by
their contract.

Phase 1 services are honest deferred boundaries: they return typed
`UNIMPLEMENTED` failures rather than pretending that security workflows are
operational. As workflows migrate, feature services gain narrowly injected
repositories, ports, and domain types.

## Command system

The command tree preserves the pinned legacy 106-leaf executable inventory.
A static catalog in `src/commands/mod.rs` is the registration source of truth;
tests prove all 106 routes resolve and have dedicated folders. Hidden legacy
commands remain hidden. There are no command aliases.

`cli` parses once with clap, extracts the canonical leaf path, resolves the
typed route, constructs a secret-free `CommandInvocation`, dispatches the leaf
adapter, and renders either a successful outcome or the stable error envelope.

## Interface target

The target interfaces are the Clap CLI, Ratatui TUI, and Tauri/React desktop. They are adapters over the same application services. Desktop integration is gated by ADR 0006 and the Phase 1 single-package spike; it must not introduce a second Rust package, backend, or business engine.

## Security posture

Business logic must not print directly, read process environment opportunistically,
invoke shells, mutate global state, or bypass authorization. CLI, TUI, backup,
recovery, and agent interfaces must reuse the same feature service operations.
MongoDB remains zero-knowledge storage. Infrastructure implementations must use
reviewed cryptography and fail closed; this phase contains ports, not real crypto.

## Current implementation status

Implemented and verified locally: package shape, module boundaries, 106-route
registration, central parsing/dispatch, typed errors, redaction/validation/time/
identifier primitives, deferred services, unit tests, release build, audit and
dependency-policy gates.

Not implemented: encrypted vault/database workflows, real cryptography, storage
adapters, protected filesystem operations, locking, keychains, process execution,
policies/grants/audit behavior, agent broker, backup/recovery, TUI, self-update,
MongoDB connectivity, migration fixtures, and cross-platform evidence.
