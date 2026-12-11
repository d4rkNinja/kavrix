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

ADR 0006 has accepted the Tauri single-package layout and ADR 0007 the React/TypeScript tooling exception, so these requirements are active for the KAV-ONB-001 desktop onboarding shell. Current implementation state: typed onboarding and application commands are explicitly registered, the build-time capability file enumerates per-command permissions, secret-bearing request fields deserialize into zeroizing types, unscoped event emission is denied in real-webview evidence, and responses are sanitized typed DTOs. No shell, arbitrary filesystem, clipboard, or remote-network plugin permission is granted. The sole external-opening exception is the official opener plugin's scoped `open_url` permission for the exact HTTPS project/documentation/maintainer URLs enumerated in `desktop/capabilities/default.json`; `open_path`, `reveal_item_in_dir`, non-default helper programs, and arbitrary URLs remain denied.

Windows production-webview evidence now includes an isolated vault unlock, Settings → About navigation, exact external-link enumeration, a denied off-scope URL, and an allowed in-scope opener invocation. ADR 0010 installed-artifact evidence covers the console/windowed entry-point split, shortcuts, CLI onboarding, in-use CLI refusal, and uninstall cleanup on this host. Evidence remains incomplete for signed updater installation, full production-webview business workflows, visual/accessibility resizing, picker settlement, Linux/macOS runtime behavior, and interactive installer copy review. Desktop security claims beyond the recorded probes must not be made.
