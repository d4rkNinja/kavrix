# Kavrix desktop frontend

This is the approved React/TypeScript presentation workspace for the future Kavrix Tauri desktop interface. It is governed by ADR 0007 and `rules/07-desktop-rules.md`.

## Boundary

This workspace contains presentation components, styling, accessibility behavior, frontend tests, and future thin typed IPC adapters only. It must not implement cryptography, storage, authorization, policy/grant evaluation, migration, audit semantics, business validation, secret persistence, CLI behavior, or backend/server logic. Rust remains the only application engine.

Tauri IPC is not integrated yet. ADR 0006 and the single-package Tauri spike still govern that work.

## Commands

```sh
npm ci
npm run dev
npm run typecheck
npm run lint
npm run test
npm run build
```

Use the shadcn/ui primitives in `src/components/ui/` rather than creating ad hoc duplicate primitives. Project-specific compositions belong outside that registry directory.
