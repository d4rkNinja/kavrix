# Onboarding and initial setup

**Feature ID:** `KAV-ONB-001`  
**Specification status:** implementation specification with evidence-bound status

## Purpose and user problem

First-time users need a guided, safe path from installing Kavrix to a verified encrypted vault without understanding storage internals. Onboarding introduces the product, configures local or MongoDB storage, collects the master and recovery passphrases through approved secret channels, creates the owner key/database/default vault/recovery kit, verifies the result, and selects the initialized profile.

## Existing implementation status

The legacy Node.js implementation shipped substantial interactive and scripted initialization behavior. The Rust branch previously exposed only a thin scaffolded `init` route and deferred services. `KAV-ONB-001` is the dedicated feature family for the new shared Rust onboarding engine and interface adapters. The pre-existing `KAV-SYS-001`/`OP-SYS-001` system-initialization registry entries remain compatibility/index entries; they are not overwritten or reinterpreted silently.

Current implementation evidence must be read from `docs/engineering/validation-evidence.md` and the migration matrices rather than inferred from this specification. At the current evidence snapshot, local initialization is implemented end-to-end for the CLI non-interactive contract (black-box subprocess evidence) and for the desktop IPC contract, where the strongest UI evidence remains raw-IPC webview probes rather than the real production React UI being driven or visually verified. Authoritative legacy-generated onboarding fixtures under `compat/fixtures/onb001` prove byte-level read/reserialization compatibility for the generated owner key, recovery kit, containers, plaintexts, and revision anchors, and a live loopback single-node MongoDB replica-set initialization passed in an earlier verification snapshot. The final coordinated macOS gate sweep passes against the remediated source: 185 Rust unit/integration tests plus 9 black-box CLI tests, 71 frontend tests, release build, boundary/docs checks, audit, and deny. The live MongoDB test remains ignored/unrun in that final sweep because repository-local `mongod` tooling was absent. A later native Windows snapshot proved release-binary non-interactive CLI onboarding and authenticated verification; guided interactive onboarding remains covered by scripted adapter tests rather than PTY automation. None of this proves the complete legacy corpus, the full MongoDB matrix, Windows desktop/installer behavior, packaging, visual/accessibility UX, or release readiness.

## Proposed improvements

- One reusable Rust onboarding service consumed by CLI and desktop adapters.
- Real backend progress events rather than simulated timers.
- Existing-installation and incomplete-setup detection with safe recovery guidance.
- Local-first default storage with advanced MongoDB configuration hidden until requested.
- Independent recovery-kit protection and mandatory verification before completion.
- Explicit initialization stages, publication boundaries, cancellation boundaries, and failure reconciliation.
- Repo-local isolated test fixtures only; tests must never write to real home/config directories.

## User journeys

A first-time CLI user runs `kavrix init`, accepts the recommended local encrypted database, enters a master passphrase and recovery passphrase through masked prompts, accepts the default `Personal` vault, reviews a sanitized summary, watches real initialization stages, and reaches credential management without a forced tour. A desktop user follows the same seven steps in a focused native window with an accessible persistent stepper.

An existing installation is detected before initialization and is not overwritten. A user whose initialization is interrupted can inspect incomplete protected state and receive non-destructive recovery guidance. Automation uses non-interactive JSON output and protected stdin frames rather than plaintext command arguments.

## Business rules

- Local encrypted storage is the default; MongoDB is advanced user-managed zero-knowledge storage.
- Existing configured installations are never overwritten or forced through initialization again.
- Master and recovery passphrases use the shared Rust policy and independent confirmation. Recovery configuration is mandatory for initial setup because it is the only independent recovery path in the current product model.
- The first vault is independent encrypted storage and defaults to `Personal`; no context/service/item hierarchy is introduced during onboarding.
- MongoDB URIs and passphrases are secret inputs, never persisted in configuration, logs, frontend storage, analytics, progress events, or command arguments.
- Initialization is serialized cross-process, uses protected owner-only files, validates distinct destinations, and fails closed on ambiguity.
- Completion is reported only after owner-key, datastore, vault, recovery-kit, and profile-selection verification succeeds.

## Domain entities

`OnboardingState`, `OnboardingStatus`, `PlatformDefaults`, `StorageConfiguration`, `VaultConfiguration`, `RecoveryConfiguration`, `InitializationRequest`, `InitializationPreview`, `InitializationProgress`, `InitializationResult`, `InitializationVerification`, `IncompleteSetupReport`, `ProtectedArtifact`, `ProfileSelection`.

## Request and response contracts

The stable operations are `onboarding_status`, `onboarding_defaults`, `onboarding_validate_storage`, `onboarding_test_connection`, `onboarding_generate_passphrase`, `onboarding_validate_passphrase`, `onboarding_validate_vault`, `onboarding_validate_recovery`, `onboarding_preview`, `onboarding_initialize`, and `onboarding_inspect_incomplete`. Detailed schemas, secret-bearing fields, stage names, and error categories are defined in `docs/contracts/onboarding.md`.

Responses contain sanitized paths, identifiers, booleans, validation findings, and storage summaries. They never contain passphrases, MongoDB URIs, portable keys, recovery keys, decrypted values, or credential plaintext.

## Validation rules and permissions

Validation covers profile IDs, vault names, passphrases and confirmations, independent recovery material, protected destination type/link/permission/occupancy, canonical distinctness of protected paths, MongoDB database/collection names, TLS/transport policy, connectivity, transaction capability, and existing-installation conflicts. Rust validation is authoritative in every interface; frontend checks are convenience feedback only.

Initialization requires permission to create owner-only protected files/directories and to write the non-secret profile registry. It does not require broad shell or unrestricted filesystem access.

Parent/destination directory permissions are intentionally not a gate: a
user-chosen folder may be a drive root (`D:\kavrix`), a home subdirectory, or
a shared/writable directory. The engine creates every protected file
(vault container, owner key, recovery kit, anchors, registry) with its own
owner-only DACL (Windows) or mode 0600 (macOS/Linux), publishes it through a
create-new staging object, and revalidates it after publication, so the file
objects themselves — not the parent directory — are the secrecy boundary.
Existing directories are accepted as real non-link directories; only
directories Kavrix itself creates are owner-only from creation.

## CLI, TUI, and desktop interactions

- **CLI** — `kavrix init` owns guided terminal onboarding and explicit non-interactive JSON/stdin-frame onboarding. It maps arguments/frames into typed service requests and renders sanitized human or JSON output only.
- **TUI** — A future Ratatui adapter must consume the same onboarding service and contracts. No separate onboarding business logic is approved for TUI.
- **Desktop** — The React onboarding screen consumes narrow typed Tauri commands and progress events. It provides the stepper, forms, pickers, tooltips, validation display, and completion navigation only; Rust remains authoritative.

## Service dependencies

The onboarding service coordinates database initialization, vault creation, owner-key management, recovery-kit creation/verification, profile/configuration persistence, cryptography primitives, protected filesystem operations, storage adapters, initialization locking, and platform defaults. It must not reimplement those feature services or primitive cryptography inside interface adapters.

## Edge cases and failure scenarios

Relevant scenarios include existing databases/owner keys/profiles, occupied or symlinked destinations, permission denial, path collisions across case-insensitive filesystems, MongoDB connection failure, standalone/non-transactional MongoDB deployments, TLS rejection, malformed passphrases, mismatched confirmations, interrupted initialization, duplicate initialization requests, publication uncertainty, profile-registry write failure, recovery-kit verification failure, cancellation after publication begins, and hostile terminal/browser output.

Automatic cleanup is limited to artifacts conclusively created by the failed initialization before external publication. It never deletes pre-existing user data and treats uncertain commits as retained protected state.

## Compatibility considerations

Newly initialized artifacts target the documented legacy versioned formats where practical, including the database container, encrypted catalog/vault envelopes, owner key armor, recovery kit JSON, Argon2id parameters, XChaCha20-Poly1305-IETF, HKDF domain separation, and profile-registry schema. Any intentional byte-level or behavioral deviation must be recorded in the migration matrices. Legacy command compatibility is preserved where it does not weaken security or require secret plaintext in arguments.

## Acceptance criteria

- CLI and desktop initialization succeed end-to-end for local storage using the same Rust service.
- MongoDB validation/connectivity/transaction checks are implemented; real MongoDB initialization is verified only when a transaction-capable test deployment is available.
- Equivalent CLI and desktop requests produce equivalent validation and initialization outcomes.
- Existing installations cannot be silently overwritten.
- Recovery kit creation and verification are mandatory and pass before completion.
- Progress is emitted from real service stage transitions.
- Cancellation and failure behavior preserve safe recoverable state and never delete pre-existing data.
- No secrets appear in output, logs, persisted configuration, frontend storage, tests, or crash-facing error envelopes.
- Rust, CLI, IPC, frontend, security, concurrency, and regression tests pass using repo-local cleaned test data.
- Documentation and evidence registries reflect actual verification rather than aspiration.

## Test scenarios

Required coverage includes successful local initialization; MongoDB success against a real supported deployment when available; invalid storage, names, TLS policy, connectivity, and transaction capability; passphrase policy and mismatch; invalid vault metadata; unsafe/occupied/symlinked destinations; existing installation detection; recovery verification failure; interruption; duplicate/concurrent initialization; safe cancellation; incomplete setup reconciliation; profile publication failure; non-interactive CLI JSON and malformed frames; Tauri IPC validation; stepper navigation/back state; secret exposure scans; and CLI/desktop parity. Tests use synthetic secrets and repository-local disposable directories with cleanup.
