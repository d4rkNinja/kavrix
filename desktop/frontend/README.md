# Kavrix desktop frontend

This is the approved React/TypeScript presentation workspace for the future Kavrix Tauri desktop interface. It is governed by ADR 0007 and `rules/07-desktop-rules.md`.

## Boundary

This workspace contains presentation components, styling, accessibility behavior, frontend tests, and thin typed IPC adapters only. It must not implement cryptography, storage, authorization, policy/grant evaluation, migration, audit semantics, business validation, secret persistence, CLI behavior, or backend/server logic. Rust remains the only application engine.

Typed Tauri IPC for the KAV-ONB-001 onboarding workflow is integrated: the React onboarding screen invokes the narrow `onboarding_*` command set and subscribes to operation-scoped `onboarding://progress` events through the contracts in `src/features/onboarding/`. Evidence is bounded: real macOS WebKit raw-IPC probes (development-context and a substituted-asset production-embedding probe) exercised the backend command surface, but the production React UI has not been visually exercised end-to-end, native picker settlement is unproven, and packaging/accessibility/non-macOS evidence does not exist. ADR 0006 governs the single-package Tauri integration and ADR 0007 governs this workspace; see `docs/engineering/validation-evidence.md` for the current evidence snapshot.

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
