# Rule 07 — Desktop and Tauri rules

## Architecture

Desktop is an interface to the same Rust application services. It must invoke typed Rust operations through Tauri IPC. It must not:

- launch CLI subprocesses for ordinary CRUD or authorization workflows;
- implement a REST API between React and Rust;
- implement business rules in TypeScript;
- use a generic IPC endpoint that can execute arbitrary Rust or shell operations;
- persist plaintext credentials in browser storage, frontend caches, analytics, crash reporting, Redux persistence, or development logs.

## Trust boundary

Treat the webview as a separate trust boundary. Every privileged Tauri command is independently validated and authorized in Rust. Secret-bearing responses require explicit authorization and must not be broadcast through broad application events.

## Least privilege

- Explicitly register every Tauri command.
- Use typed request/response contracts.
- Use least-privilege capabilities and explicit command permissions where supported.
- Use trusted local frontend assets.
- Apply a restrictive content security policy and restricted navigation.
- Do not enable arbitrary shell execution or unrestricted filesystem plugin permissions.

## Lifecycle and secrets

- Expensive cryptographic operations must not block the UI thread; use approved background execution while preserving synchronous business-core design where possible.
- Secret-entry fields may temporarily exist in JavaScript memory. Minimize lifetime and document that webview memory erasure is limited.
- Closing a window is not cryptographic vault locking. Implement explicit lock semantics and key destruction.
- Cancellation, shutdown, and partial operations must be graceful and auditable.

## Layout constraint

The standard Tauri project layout conflicts in part with the existing root-package layout. ADR 0006 and the Phase 1 integration spike own the single-package integration decision; ADR 0010 owns the approved two-entry-point console/windowed executable split. Do not create a second Rust package or any additional production executable beyond those two targets to make the directory tree look conventional.


## Approved frontend tooling scope

React, TypeScript, Vite, Tailwind CSS, and shadcn/ui are approved only inside `desktop/frontend/` as presentation assets. Node/npm is permitted there for dependency management, linting, tests, and asset builds. TypeScript must not implement cryptography, storage, authorization, policy/grant evaluation, migration, audit semantics, business validation, secret persistence, CLI behavior, or backend/server logic. Tauri runtime integration remains governed by ADR 0006 and the single-package spike. Desktop UI implementation must reuse the installed shadcn/ui component primitives in `src/components/ui/` rather than creating ad hoc duplicates; project-specific composition components belong outside that registry directory.
