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

ADR 0006 has accepted the Tauri single-package layout and ADR 0007 the React/TypeScript tooling exception, so these requirements are active for the KAV-ONB-001 desktop onboarding shell. Current implementation state: typed onboarding commands are explicitly registered, the build-time capability file enumerates per-command permissions with event listen/unlisten only (no shell, filesystem, clipboard, or network plugin permissions), secret-bearing request fields deserialize into zeroizing types, unscoped event emission is denied in real-webview evidence, and responses are sanitized typed DTOs. Evidence remains incomplete for production embedded-runtime CSP/navigation enforcement, packaging, Windows console behavior, non-interactive CLI separation under packaging, visual/accessibility behavior, picker settlement, and every non-macOS platform; the latest remediation wave has no post-change gate evidence. Desktop security claims beyond the recorded macOS raw-IPC probe evidence must not be made.
