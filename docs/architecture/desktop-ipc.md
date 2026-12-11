# Desktop IPC architecture

## Approved direction

The desktop interface is Tauri plus React/TypeScript. ADR 0007 approves the `desktop/frontend/` presentation asset workspace, ADR 0006 accepts the single-package desktop shell, and ADR 0010 approves the synchronized console/windowed entry-point split. Typed IPC and build-time least-privilege ACL integration exist, with macOS raw-IPC evidence and Windows production WebView2 unlock/About/opener smoke evidence. Complete business-webview workflows, visual/accessibility behavior, signed updater installation, packaging beyond the evidenced unsigned Windows artifact, and Linux/macOS runtime remain unverified. No speculative desktop engine or privileged generic IPC endpoint may be added.

## IPC model

Desktop React calls explicit typed Tauri commands:

```text
React invoke("credential_create", { request })
  -> #[tauri::command] credential_create(...)
  -> CredentialService::create(request, context)
```

The Tauri command is an adapter only. It validates transport shape, invokes the same application service as CLI/TUI, maps typed responses, and emits no broad secret-bearing events.

## Security boundary

The webview is untrusted relative to Rust. Every privileged command is independently validated/authorized in Rust. Capabilities are least privilege; navigation/CSP are restrictive; arbitrary shell/filesystem access is forbidden. Secret-bearing responses are narrow, explicit, and minimized. Browser storage/caches/logs/analytics never persist plaintext.

## Process and lifecycle

Desktop operations use the same authoritative storage and cross-process concurrency rules as CLI/TUI. Closing a window is not cryptographic lock. Expensive operations require nonblocking orchestration while preserving bounded cancellation and cleanup. GUI launch must not interfere with non-interactive CLI behavior.

## Entry-point evidence boundary

ADR 0006 records the accepted single-package integration and its spike evidence. ADR 0010 resolves the Windows console/windowed architectural conflict by approving exactly two thin entry-point executables (`kavrix` and `kavrix-desktop`) over the same engine. Windows evidence now covers unsigned installer contents, subsystem separation, shortcut targeting, non-interactive installed-CLI onboarding, CLI-in-use refusal/retry, uninstall cleanup, and production WebView2 unlock/About smoke. Signed updater installation, upgrade/downgrade replacement, installer copy review, Linux/macOS packaging, signals/shutdown, full business workflows, and platform parity remain unverified. Process-start evidence must not be represented as resolution of those questions.
