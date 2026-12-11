# System management

**Feature IDs:** `KAV-SYS-001` through `KAV-SYS-007`  
**Specification status:** target specification with evidence-bound implementation status

## Purpose and user problem

Users need guided setup, diagnostics, safe repair, preferences, versioning, native distribution, update authenticity, and secure shutdown without encountering storage internals by default.

## Existing implementation status

Legacy ships onboarding, storage setup, default-vault behavior, doctor/diagnostics/connectivity/permission/config checks, safe repair/dry-run previews, TUI theme/reduced-motion preferences, version, npm-only self-update, and partial shutdown cleanup. Rust has version output and scaffolding only for this family; the guided onboarding/default-vault capability itself is implemented under the dedicated `KAV-ONB-001` family (`docs/features/onboarding.md`) rather than under `KAV-SYS-001`, which remains a compatibility/index entry.

## Desktop appearance preferences (KAV-SYS-004)

Implemented in `desktop/frontend/src/features/appearance/`:

- one versioned appearance configuration (theme, visual preset, accent, three
  font layers, font size, density, motion) persisted in vault-independent
  local storage; a corrupt record recovers field by field and an unversioned
  record migrates forward;
- an `AppearanceProvider` that applies the resolved theme, preset, accent,
  fonts, size, density, and motion as `data-*` attributes, follows OS
  light/dark changes, and defers to the OS reduced-motion preference;
- a pre-paint script in `index.html` so a saved theme or font never flashes
  the default on startup;
- a persistent desktop titlebar light/dark toggle that reads the resolved
  theme and writes an explicit light or dark preference through the same
  versioned configuration; System remains available in Settings → Appearance;
- Settings → Appearance with visual theme cards, preset and accent choices,
  font selectors with a live preview, size/density/motion controls, a compact
  demonstration preview, and a reset that leaves vault data untouched;
- locally bundled Fontsource families (Doto, Pixelify Sans, Geist Sans,
  Inter, IBM Plex Sans, JetBrains Mono, Geist Mono, IBM Plex Mono); no CDN.

Deferred: TUI preference parity, user-defined themes, and OS high-contrast
mode beyond the existing system theme and reduced-motion signals.

## Desktop application updates and About (KAV-SYS-005/006)

Implemented for the Tauri desktop shell:

- the official `tauri-plugin-updater` performs semantic-version comparison,
  signed artifact verification, platform artifact selection, download, and
  install handoff; Kavrix does not implement package cryptography itself;
- typed IPC exposes status, manual check, download, install, and restart
  operations. Duplicate concurrent operations, duplicate downloads of the
  same checked artifact, missing checks, and stale artifact mismatches fail
  with typed errors. Downgrades are disabled and HTTPS endpoints are required;
- desktop-launched managed executions are tracked in process. Update install
  is refused while one is active, and after a successful non-Windows install
  new executions remain blocked until the required restart. Windows uses the
  official passive-NSIS handoff, which closes the process and reopens the
  installed application rather than resolving a post-install IPC promise;
- update preferences are local non-secret interface state: automatic checks
  default on, automatic download defaults off, and post-update release notes
  default on. Automatic startup/periodic checks run in the background without
  blocking onboarding, unlock, or workspace initialization. The interface
  exposes last-check state and a manual check;
- the update dialog shows current/available versions, release date/size when
  present, release notes, real download/verification progress, typed failure
  state, active-execution blocking, changelog link, and platform-appropriate
  install/restart actions. The one-time What's New dialog is keyed by the
  acknowledged installed version;
- Settings → About shows the Kavrix mark, product description, version,
  release channel, build profile, platform, update state, verified public
  maintainer information, MIT/license acknowledgement, resource links, and a
  sanitized Copy System Information action. The copy contains no credentials,
  environment values, vault paths, or user-local filesystem paths;
- external links use the official opener plugin with an exact-URL production
  scope rather than shell execution or unrestricted navigation;
- the release workflow is tag-driven and validates that the tag, Cargo
  package, Tauri metadata, and frontend package versions match before building
  signed Linux, macOS, and Windows updater artifacts in GitHub Actions. It
  requires a matching `CHANGELOG.md` section and publishes those notes to the
  GitHub release/updater manifest. Signing keys remain only in CI secrets.

Verification boundary: updater state/concurrency unit tests, frontend tests,
workflow syntax validation, unsigned Windows packaging, production-webview
About/open-link smoke evidence, and installer lifecycle evidence exist for the
current Windows host. A real signed end-to-end update between two published
releases, invalid-signature/interrupted-download matrix validation, macOS and
Linux runtime packaging, migration failure recovery, and an actual tag run of
the release workflow remain unverified. Local unsigned builds intentionally
report that signed updater support is not configured.

## Proposed improvements

- Native distribution/update design replacing npm assumptions.
- Cross-interface preferences and secure shutdown semantics.
- Clear evidence matrix for platform support.

## User journeys

Run onboarding; create default storage/vault; run doctor; preview repair then apply; check version/update; set theme/reduced motion; shut down cleanly with key/session cleanup.

## Business rules

- Diagnostics never expose secrets or credential-bearing URIs.
- Repair is explicit, dry-run first where mutation is possible, and never weakens ACL/TLS/validation silently.
- Update authenticity must be verified in the native channel; legacy npm self-update is not automatically compatible.
- Shutdown best-effort destroys key/session material and terminates/broker-child cleanup according to ownership.

## Domain entities

`OnboardingState`, `DoctorReport`, `ConnectivityCheck`, `IntegrityCheck`, `PermissionCheck`, `RepairPlan`, `RepairResult`, `ApplicationPreferences`, `VersionInfo`, `UpdateMetadata`, `ShutdownPlan`.

## Request and response contracts

init/status/doctor/repair/preferences/version/update/shutdown. Responses are machine-safe summaries with findings, severity, evidence, remediation; no secrets.

## Validation rules and permissions

Validate paths, profile count/schema, permissions, connectivity, transactions, rollback anchors, config schema, update signatures/provenance/rollback policy, theme values, and platform capabilities.

## CLI, TUI, and desktop interactions

- **CLI** — CLI: owns init/status/doctor/repair/preferences/version/update automation and non-interactive behavior.
- **TUI** — TUI: provides guided onboarding, health dashboard, repair review, preferences, theme/reduced-motion settings, and lock/shutdown behavior.
- **Desktop** — Desktop: provides guided setup, diagnostics, preferences, repair review, update notices, and secure shutdown through typed IPC.
## Service dependencies

Storage/vault/key/session services, protected filesystem, platform adapter, packaging/update infrastructure, audit/redaction, configuration.

## Edge cases and failure scenarios

Corrupt profile registry, non-owner permissions, unavailable keychain/MongoDB, partial update, hostile update server, rollback attack, missing platform support, repair racing active writer, terminal/webview shutdown crash, diagnostic output leaking connection strings.

## Compatibility considerations

Preserve pinned legacy behavior unless an explicit approved deviation/migration exists. Record command and data deviations in the migration matrices.

## Acceptance criteria

- One shared Rust service owns business behavior.
- Required positive/negative/security/concurrency/interface evidence exists before verification.
- Interface adapters share validation, authorization, transactions, cryptography, and audit outcomes.
- Feature status, contracts, matrices, and validation evidence are updated with implementation.

## Test scenarios

Use synthetic secrets and isolated/disposable infrastructure. Include malformed input, tampering, authorization denial, expiration/revocation/conflict, cancellation, bounds, redaction/plaintext-canary, migration/compatibility, and real-platform integration tests appropriate to the feature.
