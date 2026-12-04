# System management

**Feature IDs:** `KAV-SYS-001` through `KAV-SYS-007`  
**Specification status:** target specification with evidence-bound implementation status

## Purpose and user problem

Users need guided setup, diagnostics, safe repair, preferences, versioning, native distribution, update authenticity, and secure shutdown without encountering storage internals by default.

## Existing implementation status

Legacy ships onboarding, storage setup, default-vault behavior, doctor/diagnostics/connectivity/permission/config checks, safe repair/dry-run previews, TUI theme/reduced-motion preferences, version, npm-only self-update, and partial shutdown cleanup. Rust has version output and scaffolding only for this family; the guided onboarding/default-vault capability itself is implemented under the dedicated `KAV-ONB-001` family (`docs/features/onboarding.md`) rather than under `KAV-SYS-001`, which remains a compatibility/index entry.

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
