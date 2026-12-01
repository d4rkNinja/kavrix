# ADR 0006 — Tauri single-package integration

**Status:** proposed / blocked pending spike

## Context

Kavrix requires one Cargo package and one user-facing `kavrix` executable. Standard Tauri v2 projects normally use a separate `src-tauri` Cargo package. The product vision nevertheless permits React frontend dependency management while requiring one Rust engine. ADR 0007 now permits TypeScript only in the approved `desktop/frontend/` presentation workspace; the remaining decision is the Tauri single-package runtime/build integration.

## Decision required

Choose the exact layout and build mechanism for Tauri inside one Rust package. Candidate direction: keep root `Cargo.toml`/`src`, place Tauri metadata in a non-crate directory, and use `tauri::generate_context!` with a custom config path if validated. Alternatives must not create additional production binaries or a second business engine without explicit approval.

## Evidence required

A Phase 1 spike must prove GUI launch, terminal IO, non-interactive CLI behavior, exit codes, signals, packaging, asset embedding, capabilities/CSP, dev/prod workflows, and Windows console behavior. If constraints cannot be met, document the trade-off and alternatives rather than silently adding executables.

## Consequences

React/TypeScript frontend tooling may be introduced only as frontend assets after approval; it remains prohibited as an application/business engine.
