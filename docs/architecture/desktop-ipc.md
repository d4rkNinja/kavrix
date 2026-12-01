# Desktop IPC architecture

## Approved direction

The desktop interface is Tauri plus React/TypeScript. ADR 0007 approves the `desktop/frontend/` presentation asset workspace, which now exists as a non-privileged React/Vite/shadcn scaffold. Tauri IPC implementation remains blocked until ADR 0006 validates single-package Tauri integration. No speculative desktop engine or privileged IPC endpoint may be added before that decision.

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

## Single executable spike

Phase 1 must validate whether one `kavrix` executable can satisfy GUI launch, terminal IO, exit codes, signals, packaging, and Windows console behavior. Standard Tauri normally expects a `src-tauri` Cargo project. `tauri::generate_context!` supports custom config paths, suggesting root-package integration may be possible, but this is unproven until a real spike. If a platform constraint requires compromise, document it in ADR 0006 rather than silently adding binaries.
