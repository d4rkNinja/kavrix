# Desktop security

The webview is a separate trust boundary. Rust is authoritative for validation, authorization, cryptography, storage, process execution, and audit.

## Required controls

- Explicit command registration and least-privilege capabilities.
- Typed IPC contracts validated in Rust.
- Restrictive CSP, trusted local assets, restricted navigation.
- No arbitrary shell execution, generic IPC execution, or unrestricted filesystem plugin permissions.
- No plaintext secrets in browser storage, persistent frontend state, caches, analytics, crash reports, logs, or broad events.
- Secret-bearing responses are narrow and explicitly authorized.
- Background work has cancellation, progress, and shutdown semantics.
- Closing a window is not vault locking.

## Implementation gate

Desktop security requirements are inactive until ADR 0006 approves the Tauri/single-package layout and React/TypeScript tooling exception. At that point the Phase 1 spike must produce evidence for IPC registration, packaging, Windows console behavior, non-interactive CLI separation, CSP/capabilities, and secret-response minimization.
