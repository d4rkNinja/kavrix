# Production readiness

Status of the Rust implementation on `main-rust` after the hardening and
performance wave. This document distinguishes what is implemented and
verified from what is deferred; it does not upgrade the project's status.

## Current status

Per `AGENTS.md`, the Rust implementation is a Phase 1 architectural foundation
and development preview. It is **not** declared production-ready or a
compatible replacement for the legacy implementation until the compatibility
fixtures, product workflows, platform matrix, and release gates are complete.

## What is implemented and verified

- One Cargo package, one `kavrix` executable, modular monolith boundaries
  enforced by `scripts/check-module-boundaries.py`.
- Authenticated, versioned vault envelopes with reviewed primitives
  (Argon2id KDF floors, HKDF, ChaCha20-Poly1305, HMAC), revision
  preconditions, and fail-closed parsing.
- Protected filesystem operations and permissions, terminal-output
  sanitization, masked secret input, and argv-only child execution.
- Local-file and MongoDB storage adapters over the same inward port; the
  MongoDB adapter is structurally unable to decrypt vault records.
- CLI, Ratatui TUI, and Tauri IPC adapters over the same business services.
- 388 library tests (1 ignored), 21 CLI black-box tests, 2 organization-parity
  tests, and 232 desktop frontend tests, plus the boundary, documentation, and
  UI anti-slop checks.

## Production-completeness audit

A full-tree audit for production mocks, placeholders, fake success paths, and
permissive authorization found:

- No `todo!()`, `unimplemented!()`, `TODO`, `FIXME`, `XXX`, or `HACK` in `src/`.
- No `unsafe` in `src/` (`#![forbid(unsafe_code)]`).
- No allow-all authorization placeholder: every incomplete route fails closed
  with a typed error.
- No silent-success body outside test doubles.

The dominant risk is therefore the size of the unimplemented surface, not
dishonest success. 57 of 191 executable CLI routes return a typed
unimplemented error (policy, recovery, backup, grant, session, transfer,
agent, audit, and related database routes). Nine feature services are still
deferred wrappers.

Major gaps recorded for the handoff:

1. Session/keychain capability has a port but no implementation.
2. Policy and grant evaluation are absent while execution proceeds.

Execution now spawns children through the `ProcessRunner` port owned by the
execution feature module and implemented by
`infrastructure::process::LocalProcessRunner`, injected from `bootstrap`.
The TUI, desktop organization, and migrate adapters resolve their services
from the composition root.

Credential version history is now reachable: `kavrix item history
list|show|restore` call the existing authenticated history service, with
restore requiring explicit confirmation.

## Interface-integration audit (2026-12-09)

A complete engine-to-interface audit (see
`docs/engineering/interface-integration-rules.md`,
`docs/testing/interface-parity-matrix.md`, and
`docs/testing/end-to-end-verification.md`) found the shared-engine
architecture sound — CLI, TUI, and desktop all call the same services, no
production mocks exist outside tests and the dev-only browser preview, and
execution authorization is enforced inside Rust — with three defects fixed:

1. **Tauri ACL gap:** the 12 storage commands (`profile_*`, `vault_admin_*`,
   `database_*`) were registered in Rust and called by the frontend but
   missing from the `build.rs` manifest, generated permission files, and
   `desktop/capabilities/default.json`; production would have denied them.
   All four layers now cover 117/117 commands.
2. **Windows test portability:** two CLI black-box execution scenarios drove
   `/bin/sh` unconditionally and failed on Windows; they are now gated
   `#[cfg(unix)]` (the engine correctly refuses shell spawning).
3. **Unused IPC surface:** `profile_status`/`profile_register` had no
   frontend service methods; both are now wired with secret-free-contract
   response validation and tests.

`rustix` is now a Unix-only target dependency, removing the Windows
unused-dependency warning without dropping the Unix process/locking code
that needs it.

Remaining honest limits: policy/grant evaluation is still absent (the nine
deferred areas fail closed — execution proceeds only on reveal-policy +
confirmation semantics, which is a recorded gap, not a verified control);
live MongoDB transaction evidence, native-window visual inspection, and
`cargo audit`/`deny` were unavailable in the audit environment. The Rust
implementation remains a Phase 1 development preview per `AGENTS.md`; this
audit does not upgrade that status.

## What is deferred

- MongoDB transaction-capable integration evidence (requires a live server).
- Windows ACL/process evidence on native Windows.
- Full legacy compatibility fixtures and the platform support matrix.
- Desktop packaging and production embedded-frontend behavior.

## Hardening and performance wave

The wave removed placeholders, consolidated duplicated paths, and optimized
startup, storage reads, credential hot paths, TUI refreshes, and the desktop
bundle. See `docs/performance/optimization-report.md`,
`benchmark-results.md`, and `build-optimization.md`.

No authorization check, KDF floor, authenticated envelope, revision check,
filesystem protection, or secret-handling rule was weakened. The permanent
rules live in `docs/engineering/performance-rules.md`.

## How to verify

```sh
cargo fmt --all -- --check
cargo check --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release
python3 -B scripts/check-module-boundaries.py
python3 -B scripts/check-docs.py
python3 -B scripts/check-ui-anti-slop.py
npm --prefix desktop/frontend run typecheck
npm --prefix desktop/frontend run lint
npm --prefix desktop/frontend run test
npm --prefix desktop/frontend run build
```

`cargo audit` and `cargo deny` are also required by `AGENTS.md`; both pass on
this tree (audit reports four allowed warnings, deny reports advisories, bans,
licenses, and sources ok).
