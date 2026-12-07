# Feature 08/09 storage and profile management handoff

## Status

**In progress — not feature-complete and not release evidence.** This change implements a substantial real vertical slice, but the full assigned definition of done is not met.

## Implemented in this change

- Reused and extended the existing encrypted local-file and zero-knowledge MongoDB storage ports; no storage engine was rebuilt.
- Added `delete_vault_transactional` port behavior already present in the working tree and integrated vault lifecycle operations through it.
- Completed shared `VaultService` use for authenticated vault list/create/select/default/rename/integrity-preview/remove with revision preconditions and transactional catalog+vault mutations.
- Replaced scaffolded `ProfileService` with a typed service over the protected version-2 `profiles.json` registry:
  - list/status/select/remove;
  - registry mutation under cross-process lock and atomic protected publication;
  - registration of an existing database only after passphrase-opening the owner key file and matching its database identity/key slot to stored database metadata;
  - additional profile initialization by reusing the complete onboarding engine rather than duplicating initialization.
- Extended onboarding with `onboarding_initialize_additional_profile`, preserving first-installation protection while permitting non-overwriting additional profiles.
- Replaced scaffolded `DatabaseService` with structural local-database status and backend connectivity checks that do not expose plaintext or persist MongoDB URIs.
- Wired CLI operations: `db profile list/status/use/remove/add`, `db status`, `db ping`, `db vault list/status/create/rename/use/remove`, and top-level `vault list/status` adapters.
- `db profile add --initialize` now initializes a new additional database/profile using exact protected stdin frames or masked interactive prompts.
- Added Tauri IPC commands for profile list/status/use/remove/register, database status/ping, and vault admin list/create/use/rename/remove.
- Added a React Storage screen exposing database status, profile selection/removal, and authenticated vault lifecycle operations. Selecting/removing profiles locks the credential context; vault switching re-locks for explicit re-authentication.
- Manual macOS CLI evidence: initialized a local encrypted database, listed authenticated vault metadata, and listed profile routing successfully. Evidence artifacts were under `target/kavrix-test-tmp/manual-f08/`.

## Important gaps / blockers

- Ratatui storage/profile/vault-management workflows are **not implemented**. Existing TUI remains credentials/organization/notes focused.
- `db init`, key management, recovery management, doctor repair, and migration command adapters remain scaffold/fail-closed except where onboarding already exists through `kavrix init`.
- Profile registry remains the Rust version-2 `profiles.json` format. It does not implement legacy `datastore-profiles.json` schema-v1-read/v2-write byte compatibility and does not yet carry description/created/modified/revision metadata requested by the target model.
- `DatabaseService::status` is structural for local databases and non-authenticated; MongoDB inspection requires URI/ping and does not yet provide full authenticated database-wide verification.
- Registry writes in onboarding/profile service now use locking/atomic publication, but some pre-existing vault default mutation code still writes the registry directly rather than through `ProfileService`; this is a reuse violation to fix.
- Profile removal invalidates desktop credential access, but there is no broader cross-process session invalidation model because CLI is invocation-scoped.
- Live MongoDB replica-set evidence for the new profile/vault workflows is not recorded in this handoff.
- Raw Tauri IPC probes for the new storage commands, cross-interface parity automation, TUI tests, Windows evidence, cargo release gates, and full documentation matrix updates are incomplete.
- Subagent delegation was unavailable in the parent environment (`Permission denied: no API providers are available`), so orchestrated independent review could not be performed.

## Security notes

- No MongoDB URI is written to the registry. URI input remains per-operation secret input.
- Profile registration requires proving the owner key file and database identity/key-slot binding.
- Vault labels are treated as private authenticated catalog data; CLI JSON defaults to omitting labels unless human output or explicit label display is used.
- Vault removal rejects final, active, and default vaults and requires exact-name/revision preconditions.
- Desktop profile selection/removal explicitly locks the credential service before reauthentication.

## Validation performed so far

- `cargo fmt --all -- --check` passed after formatting.
- `cargo check --locked --all-targets` passed after the service/IPC wiring.
- `python3 -B scripts/check-module-boundaries.py` and `python3 -B scripts/check-docs.py` passed.
- `cargo clippy --locked --all-targets -- -D warnings` **failed** with 48 library errors plus test-target errors. Many are in the pre-existing uncommitted vault/history integration work and must be fixed without weakening lint rules.
- Focused onboarding integration test `initialize_produces_verified_end_to_end_artifacts` passed.
- Full `cargo test --locked` passed: 304 library tests, 14 CLI black-box tests, 2 organization parity tests, and doc-test harness all successful (1 pre-existing ignored test).
- Frontend `npm run typecheck` passed.
- Frontend `npm run test` passed: 13 files / 176 tests. Frontend lint completed with warnings only; no lint failure was reported.
- Manual CLI local-file end-to-end evidence passed as described above.

## Required next steps

1. Finish/verify full Rust gates: `cargo fmt --check`, `cargo clippy -D warnings`, full `cargo test`, release build, boundary/docs scripts, audit/deny.
2. Implement TUI storage/profile/vault workflows over the same services; do not duplicate business rules.
3. Refactor vault default/profile mutation into `ProfileService` so registry ownership is single and lock-protected everywhere.
4. Add authenticated database verification, repair, migration, key, and recovery services or keep those commands explicitly fail-closed with accurate documentation.
5. Add raw IPC probe coverage for every new Tauri command and frontend service contract tests.
6. Run live loopback MongoDB replica-set transaction/rollback/fork tests or record an explicit blocked environment result.
7. Decide/implement legacy registry compatibility and schema evolution. Preserve version-2 readability and document intentional deviations.
8. Update command/compatibility matrices and security invariant evidence before marking any feature row implemented or verified.
