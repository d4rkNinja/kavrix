# Changelog

All notable Kavrix release changes are documented here. Versions use semantic versioning and entries are written for users, not as internal commit summaries.

## [0.1.0] - 2026-12-11

### Added

- Local-first encrypted vault and credential management with protected file storage, recovery material, profiles, projects, dynamic environments, secure notes, folders, tags, and usage observability.
- Command-line, terminal, and desktop interfaces over one shared Rust engine, including non-interactive CLI onboarding for environments without a GUI.
- Managed project execution with scoped environment delivery, parent-environment isolation, output redaction, timeout and exit-state recording, and durable execution history.
- Desktop update preferences, update availability dialog, signed download progress, release notes, one-time What's New presentation, and a dedicated About Kavrix page with sanitized diagnostics.
- Tag-driven Windows, macOS, and Linux desktop release automation with signed updater artifacts when release signing secrets are configured.
- Windows desktop installer packaging that places the windowed `kavrix-desktop.exe` and synchronized console `kavrix.exe` beside each other.

### Security

- Signed update verification is enforced by the official Tauri updater before installation; downgrade installation is disabled.
- Update installation is refused while desktop-launched managed credential executions are active, and the Windows installer refuses to overwrite an in-use installed CLI executable.
- Desktop external links are limited to explicit project, documentation, maintainer, issue, release, security, and website HTTPS URLs through the least-privilege opener capability.
- Secrets are never placed in update requests, release metadata, diagnostics, or Copy System Information output.

### Fixed

- Corrected Windows desktop packaging so the installer uses the windowed desktop executable rather than the console CLI executable.
- Preserved denied managed-execution records after validated post-selection authorization refusals.
- Improved concurrent execution/usage persistence and CLI/desktop execution-detail parity.
- Updated vulnerable or yanked serialization dependencies reported by RustSec.

### Known limitations

- Stored execution policies, grants, brokered agent sessions, agent inventory, revocation workflows, backup workflows, and full audit-service surfaces are still incomplete and fail closed where exposed.
- Kavrix managed execution is controlled credential delivery, not a sandbox; an authorized child process can disclose secrets delivered to it.
- Cross-platform runtime validation, live MongoDB validation, signed end-to-end update verification, and the external AI-agent production acceptance workflow remain incomplete.
