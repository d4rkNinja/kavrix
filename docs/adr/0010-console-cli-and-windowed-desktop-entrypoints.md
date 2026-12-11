# ADR 0010 — Console CLI and windowed desktop entry points

**Status:** accepted; amends the single-executable language in ADR 0006 and the earlier architecture rules

## Context

Kavrix has exactly one Rust application engine and exactly one Cargo package. The original architecture also required exactly one user-facing executable. Windows makes that requirement technically unsafe for a product that is both an interactive terminal CLI/TUI and a desktop application: a Windows executable is linked either as a console-subsystem or windows-subsystem program. A console-subsystem desktop executable can flash or own an unwanted console window, while a windows-subsystem executable does not provide correct interactive console attachment, terminal output, input, and redirection behavior for the CLI.

The first local Tauri packaging attempt also demonstrated a concrete build ambiguity: Tauri selected the package-named console binary as the desktop artifact unless `default-run` and binary metadata made the windowed target explicit. Treating the console executable as a desktop launch shim reintroduced the console-window defect and made installer shortcuts depend on CLI routing details.

The owner reviewed this conflict and approved shipping synchronized CLI and desktop entry-point binaries from the same package rather than weakening Windows terminal behavior or desktop window behavior.

## Decision

Maintain exactly two user-facing executable targets in the single Cargo package:

1. `kavrix` (`src/main.rs`) — the console CLI/TUI entry point and the product's terminal command name.
2. `kavrix-desktop` (`src/desktop-main.rs`) — the windowed desktop entry point.

Both targets are thin entry points over the same library, composition root, services, security engine, lockfile, package version, and release artifact versioning. Neither target is a separate backend, daemon, engine, updater, agent, or business-logic host. No additional production executable targets may be introduced.

The Windows desktop installer includes both synchronized binaries beside each other. Shortcuts and installer finish actions launch `kavrix-desktop.exe` directly and never pass a CLI route argument. `kavrix.exe` is present for explicit terminal use; the installer does not implicitly modify the user's PATH or claim global command availability without separate evidence.

Desktop updates must use the same versioned installer artifact for both binaries and must not silently overwrite or update an independently installed CLI outside the desktop installation directory. The installer must refuse to overwrite an in-use installed `kavrix.exe` rather than terminate it automatically, because that process may be a managed credential-injection parent.

## Consequences

- The architectural invariant is now **one engine and one Cargo package**, not one physical executable file.
- `default-run = "kavrix-desktop"` is required packaging metadata for Tauri in this multi-binary package; explicit terminal builds remain `cargo run --bin kavrix` or the compiled `kavrix` executable.
- Release packaging must verify the presence, version consistency, subsystem/type, startup behavior, upgrade behavior, and removal behavior of both binaries on Windows.
- CLI distribution outside the desktop installer remains a separate release decision. If archives or package-manager distributions are added later, they must preserve the same engine/version compatibility and must not be overwritten by desktop updates.
- Cross-platform packaging may use platform-appropriate launchers or app-bundle structure, but it must preserve the same single-engine boundary and must not introduce additional business executables.

## Evidence required

Before a distributable release claim is made, native evidence must record:

- fresh installer contents include `kavrix.exe` and `kavrix-desktop.exe` from the same package version;
- installed `kavrix.exe --help` and explicit CLI onboarding work in an isolated terminal environment;
- desktop shortcuts and finish actions start only the windowed desktop executable;
- installer update and removal handle both binaries correctly;
- installer behavior refuses, rather than kills, an in-use installed CLI executable;
- signed updater installation preserves vault data and updates both packaged binaries together.
