# Product scope

## In scope

- Native CLI using clap.
- Interactive terminal interface using Ratatui.
- Native desktop interface using Tauri, React, and TypeScript. ADR 0007 approves the `desktop/frontend/` presentation workspace and ADR 0006 the single-package Tauri integration; the implemented onboarding shell remains evidence-bound per platform and is not a production desktop interface.
- Windows, macOS, and Linux.
- One Rust application engine and one Cargo package. ADR 0010 approves exactly two thin entry-point executables: the `kavrix` console CLI/TUI and the `kavrix-desktop` windowed desktop shell.
- Encrypted local-file storage and direct zero-knowledge MongoDB storage.
- Multiple independently encrypted vaults.
- Simple and structured credentials, typed fields, folders, tags, notes, expiry/rotation metadata, version history.
- Owner keys, recovery kits, protected files, OS-backed session unlock.
- Policies, grants, secure execution, AI-agent broker authorization, activity.
- Import/export/backup/restore/migration.
- Developer project configuration, secret generation, machine-readable automation.
- Diagnostics, guided onboarding, native distribution, secure shutdown.

## Compatibility scope

The target must read legacy artifacts documented in `docs/migration/data-compatibility.md`. Write compatibility is scoped by the implementation phases; deviations must be explicit. The legacy npm self-update mechanism is not preserved as a product requirement.

## Explicitly deferred

- Hosted Kavrix cloud.
- Automatic cloud synchronization.
- Multi-user collaboration.
- Enterprise RBAC.
- Fine-grained recipient-based vault sharing.
- Full OS sandboxing.
- Transparent interception of arbitrary agent commands.
- Hardware security key integration.
- MCP server integration.
- Remote administration.

Deferred items may be documented as future possibilities but must not have speculative implementations or operational documentation.

## Out of scope security claims

Kavrix does not claim protection against privileged or same-user host compromise, keyloggers, memory inspection, screen/clipboard capture, malicious authorized child processes, or complete memory erasure. Process-scoped injection is authorization and hygiene, not containment.
