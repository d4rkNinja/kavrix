# ADR 0006 — Tauri single-package integration

**Status:** accepted for the single-package desktop onboarding shell; release remains evidence-bound per platform; amended by ADR 0010 for the approved console/windowed entry-point split

## Context

Kavrix requires one Cargo package and one user-facing `kavrix` executable. Standard Tauri v2 projects normally use a separate `src-tauri` Cargo package. The product vision permits React frontend dependency management while requiring one Rust engine. ADR 0007 permits TypeScript only in the approved `desktop/frontend/` presentation workspace; this decision governs the Tauri runtime/build integration.

## Decision

Use Tauri v2 inside the existing single Cargo package without creating `src-tauri`, a workspace, another package, or another application engine. The original single-executable constraint in this section is amended by ADR 0010, which approves exactly two thin entry-point executables (`kavrix` and `kavrix-desktop`) over the same engine.

The approved layout is:

- root `Cargo.toml`, `Cargo.lock`, `src/main.rs`, and modular monolith source remain authoritative;
- Tauri metadata lives in `desktop/tauri.conf.json`;
- least-privilege capability files live in `desktop/capabilities/`;
- desktop icons live in `desktop/icons/`;
- React/Vite presentation assets live in `desktop/frontend/`;
- `build.rs` runs `tauri-build` against `desktop/tauri.conf.json` and `desktop/capabilities/**/*`, generates the compile-time context and ACL manifests, and declares the exact onboarding command set;
- the runtime includes that context with `tauri::tauri_build_context!()` rather than duplicating context generation or registering capabilities dynamically;
- the desktop runtime is exposed through the same `kavrix` executable behind an explicit desktop launch route rather than replacing CLI parsing/dispatch.

Tauri commands are thin adapters over shared Rust application services. They do not spawn the CLI, create a REST server, expose a generic executor, or move business validation into TypeScript.

## Spike evidence

A repository-local disposable spike under `target/` validated the single-package layout on macOS and was then removed:

- exact `tauri = 2.13.0` compiled successfully; Tauri 2.13 and its current runtime stack require Rust 1.92, so the package MSRV is 1.92 while the pinned development toolchain remains newer;
- `tauri = 2.11.6` did not compile coherently when its semver-compatible runtime dependencies resolved to newer 2.13-era components, so exact coherent versions are mandatory;
- `tauri::generate_context!` accepts a custom config path relative to the Cargo manifest directory;
- current Tauri codegen requires Cargo `OUT_DIR`; a minimal build script is therefore required even though no conventional `src-tauri` crate exists;
- the original spike discovered capability files adjacent to the custom config automatically. The production integration now uses an explicit custom capability glob because the repository layout is nonstandard; the capability is embedded in the generated context rather than registered at runtime;
- `cargo check` and `cargo build` succeeded for the disposable package;
- the compiled debug application process launched and remained alive for five seconds with no stderr output before the test process was terminated;
- all spike source, build artifacts, logs, and process artifacts were deleted from `target/` after the test.

This is macOS development evidence only. It is not Windows console evidence, Linux packaging evidence, signed-release evidence, or proof of installer behavior.

## Constraints and remaining evidence required

Before cross-platform release claims are made, native evidence is still required for:

- Windows console attach/detach behavior, terminal IO, exit codes, and signals for the one CLI/GUI executable;
- Linux webview dependencies, packaging, and desktop-file behavior;
- packaged asset embedding and installer/bundle behavior on every released platform;
- production CSP/capability enforcement and navigation restrictions;
- GUI shutdown/cancellation behavior and interaction with non-interactive CLI use;
- update/signing/notarization behavior for the native release channel.

The CLI remains the default behavior of `kavrix` CLI invocations. Desktop launch must be explicit and must not break non-interactive use, help/version behavior, exit-code mapping, or scripts running without a display. The build exposes `custom-protocol` as an explicit root Cargo feature for production embedded-frontend builds; ordinary debug builds remain dev-url builds.

## Consequences

React/TypeScript frontend tooling may integrate with the desktop runtime through typed IPC, but remains presentation assets only under ADR 0007. Tauri integration does not authorize unrestricted filesystem/shell plugins, browser storage of secrets, a second business engine, or production claims on untested platforms.
