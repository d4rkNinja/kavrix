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

Most Phase 1 services remain honest deferred boundaries: they return typed
`UNIMPLEMENTED` failures rather than pretending that security workflows are
operational. The exception is the KAV-ONB-001 onboarding service, which is a
real implemented workflow composed in `bootstrap` and shared by the CLI and
desktop adapters. As workflows migrate, feature services gain narrowly injected
repositories, ports, and domain types.

## Command system

The command tree preserves the pinned legacy 106-leaf executable inventory.
A static catalog in `src/commands/mod.rs` is the registration source of truth;
tests prove all 166 executable routes resolve and have dedicated folders. Hidden legacy
commands remain hidden. There are no command aliases.

`cli` parses once with clap, extracts the canonical leaf path, resolves the
typed route, constructs a secret-free `CommandInvocation`, dispatches the leaf
adapter, and renders either a successful outcome or the stable error envelope.

## Interface target

The target interfaces are the Clap CLI, Ratatui TUI, and Tauri/React desktop. They are adapters over the same application services. Desktop integration is accepted by ADR 0006 for the single-package onboarding shell and remains evidence-bound per platform; it must not introduce a second Rust package, backend, or business engine.

## Security posture

Business logic must not print directly, read process environment opportunistically,
invoke shells, mutate global state, or bypass authorization. CLI, TUI, backup,
recovery, and agent interfaces must reuse the same feature service operations.
MongoDB remains zero-knowledge storage. Infrastructure implementations must use
reviewed cryptography and fail closed. Real reviewed cryptography now exists for
the onboarding workflow; it is not security-verified and no other workflow may
claim cryptographic protection.

## Current implementation status

Implemented and verified locally: package shape, module boundaries, 106-route
registration, central parsing/dispatch, typed errors, redaction/validation/time/
identifier primitives, deferred services, unit tests, release build, audit and
dependency-policy gates. These gates predate the latest onboarding remediation
wave and must be re-established by a clean-worktree sweep.

Implemented for the KAV-ONB-001 onboarding scope only, with macOS-bound evidence
and final gates pending after the latest remediation wave: the shared onboarding
engine, real reviewed cryptography for initialization artifacts, protected
filesystem operations and flock-based locking on Unix, local-file and zero-knowledge
MongoDB storage adapters, CLI guided/non-interactive initialization, desktop typed
IPC onboarding, legacy onboarding-format fixtures (`compat/fixtures/onb001`), and
structural incomplete-artifact inspection.

Not implemented: vault/credential operation workflows beyond initialization,
policies/grants/audit behavior, agent broker, secure execution, backup/recovery-use,
keychains, sessions, migration workflows beyond the onboarding fixture family, TUI,
self-update, production desktop packaging, and cross-platform evidence.
