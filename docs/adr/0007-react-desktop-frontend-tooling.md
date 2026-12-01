# ADR 0007 — React desktop frontend tooling scope

**Status:** accepted for frontend assets only

## Context

The desktop product direction requires a professional React interface using TypeScript and shadcn/ui. The original branch rule broadly prohibited TypeScript application code because the legacy Node.js/TypeScript implementation must not return as an application engine. That prohibition was intended to prevent a second backend/business logic implementation, not to prevent a typed desktop presentation layer.

## Decision

React, TypeScript, Vite, and shadcn/ui are approved only for desktop frontend assets in `desktop/frontend/`. This directory may contain presentation components, forms, hooks, typed IPC client adapters, accessibility behavior, frontend tests, and build tooling.

TypeScript must not implement cryptography, vault logic, storage, authorization, policy/grant evaluation, migration, audit semantics, business validation, secret persistence, CLI behavior, or a backend/server. Rust remains the only application engine.

## Relationship to ADR 0006

This decision does **not** approve the final Tauri project layout, production GUI launch, packaging behavior, command capabilities, or Windows console behavior. Those remain governed by ADR 0006 and the required single-package Tauri spike. The frontend workspace may be scaffolded before that spike because it is a presentation asset workspace, not an integrated production desktop application.

## Consequences

- `desktop/frontend/` is the only approved TypeScript application workspace.
- Node/npm tooling is permitted only for frontend dependency management, linting, testing, and asset building.
- Rust validation and authorization remain authoritative.
- TypeScript `invoke` adapters must be thin typed wrappers over explicit operation contracts.
- No generic IPC execution endpoint, REST layer, CLI subprocess for normal CRUD, Electron wrapper, or second application engine is allowed.
