# Desktop IPC architecture

## Approved direction

The desktop interface is Tauri plus React/TypeScript. ADR 0007 approves the `desktop/frontend/` presentation asset workspace, and ADR 0006 accepts the single-package desktop onboarding shell. Typed onboarding IPC and build-time least-privilege ACL integration now exist, with real development-context macOS WebKit IPC evidence. Production embedded-frontend interaction, packaging, visual/accessibility behavior, and non-macOS runtime remain unverified. No speculative desktop engine or privileged generic IPC endpoint may be added.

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

## Single executable evidence boundary

ADR 0006 records the accepted single-package integration and its spike evidence. The remaining unverified questions are production packaging, embedded-frontend interaction, installer/update behavior, signals/shutdown, platform parity, and especially Windows console behavior for one combined CLI/GUI executable. Process-start evidence must not be represented as resolution of those questions.
