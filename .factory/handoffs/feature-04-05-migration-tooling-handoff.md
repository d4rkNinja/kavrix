# Feature 04/05 legacy organization migration tooling handoff

## Scope and files changed

Canonical role followed: heavyweight delegated Rust/service/CLI implementation agent for the legacy Context -> Service -> Item to Folder/Credential organization migration.

Files intentionally added or additively edited:

- Added `src/modules/migration/mod.rs` — deterministic migration planner, transaction-local materialization, post-migration verification, and pure planner tests.
- Added `src/commands/migrate/` — non-executing `migrate` group plus dedicated executable leaf folders `preview/` and `apply/`.
- Additively edited `src/commands/mod.rs` — registered `migrate preview` and `migrate apply` only.
- Additively edited `src/modules/mod.rs` — registered the migration module.
- Additively edited `src/modules/credential/legacy.rs` — added optional encrypted payload field `organizationMigration` and strict validation.
- Additively edited `src/modules/credential/service.rs` — added narrow `write_verified_vault_migration_backup` boundary and secret-free receipt.
- Added `src/infrastructure/migration_integration_test.rs` and additively edited `src/infrastructure/mod.rs` — concrete file-store integration evidence. This was **not** the forbidden existing `credential_integration_test.rs`; the separate file was necessary because the mandatory module-boundary gate prohibits `modules` from referencing `infrastructure`, even in test code.

No changes were made to `src/bootstrap.rs`, TUI files, desktop files, Cargo files, or the existing credential integration test. No commit/push was made.

## Exact design decisions

1. **Durable marker:** encrypted payload field `organizationMigration` (`LegacyOrganizationMigration`) with `version=1`, rule `context-service-folder-v1`, status `complete`, source payload version, canonical migration timestamp, and bounded counts. Presence of the marker requires payload version 3 and makes preview report `alreadyMigrated`; apply refuses. The marker is completion evidence only, not a rollback record.
2. **Version transition:** the same transaction creates organization records and sets payload `version=3`; existing payload validation already requires version 3 whenever folder/tag/note organization data exists.
3. **Hierarchy mapping:** every legacy project context maps to a root folder; every legacy group/service maps to exactly one child folder below its context folder. The authenticated legacy schema has no deeper context/group nesting, so there is no real depth-3+ hierarchy to flatten; the depth-2 invariant is asserted by construction rather than inventing unsupported legacy nesting semantics.
4. **Normalization-equivalent duplicates:** NFKC+trim+lowercase duplicate contexts at root, or groups within the same parent context, are treated as the same organizational unit and merged into one folder. Credentials are never merged, dropped, or duplicated; original context/group records and IDs remain unchanged in the encrypted payload.
5. **Pre-existing folders:** never reused, because ownership/semantics are ambiguous before migration. Deterministic `name (2)`, `name (3)` sibling suffixes are allocated; long names are Unicode-boundary-truncated only enough to fit the suffix inside the 256-byte folder bound. Collisions/resolutions appear in preview/apply conflict output.
6. **Legacy edge whitespace:** legacy context/group labels may contain surrounding whitespace that folder names cannot represent. Only the folder display name is trimmed; original legacy records remain byte-for-byte unchanged. A `legacyNameAdjusted` warning is reported.
7. **Tags:** freeform item tags are converted to managed tag definitions. Tags on the legacy group are inherited onto every member item because groups become folders and folders have no tag semantics; this is the only way to preserve that organizational meaning in the Folder/Credential model. Normalized duplicates merge into one managed definition using `ensure_tag_ids`; existing normalized tag definitions are reused. Existing managed `item.tag_ids` are preserved and unioned. Exceeding the 100-tag per-item or vault resource bounds is blocking, never silently dropped.
8. **Ambiguous/missing references:** pure planning reports missing group/context references and assigns affected credentials to root with explicit conflicts. In production reads, malformed references normally fail earlier in `validate_structured_payload`; the root fallback is defense-in-depth for planner-visible inconsistent data, not a bypass of schema validation.
9. **Existing item folder assignments:** migration is authoritative once confirmed. Existing assignments are replaced with deterministic legacy-group mappings only after being shown as preview conflicts. Existing tag IDs are not replaced.
10. **Atomicity:** application re-plans the freshly authenticated payload inside one `CredentialService::mutate` closure. Folder creation, tag materialization, item wiring, payload version 3, completion assertions, and marker publication are one revision-checked mutation. Blocking conflicts abort before mutation.
11. **Verification:** after mutation, authoritative storage is re-read. Evidence checks include item count/order IDs, per-item field counts, non-organizational metadata equality (excluding only `folder_id`/`tag_ids` because those are the intended additive changes), exact folder assignments, exact tag assignments, created folder/tag records, and marker presence. The CLI reports these checks and exits with integrity failure if any fail.
12. **Backup:** because the general backup service is still scaffolded/deferred, a narrow migration-specific encrypted snapshot writer was added to `CredentialService`. It authenticates/decrypts the source vault in memory through the normal path, writes only encrypted database/vault records as canonical JSON to a create-only owner-only protected file, reads it back bounded, byte-compares it, and reparses/compares both encrypted document models. Failed verification removes the artifact best-effort and blocks migration.
13. **CLI:** `kavrix migrate preview` is read-only and emits the combined inspect/dry-run report. `kavrix migrate apply` requires `--backup-file <path>` plus `--confirm` or an interactive confirmation whose prompt includes the planned context/group/item scope and conflict/blocking counts. `--json` output is structured and control-sanitized. No secret values are emitted.

## Verification evidence

Commands run in this worktree:

- `rustfmt --edition 2024 --check` on all owned/touched Rust files listed above: **passed**.
- `cargo test --locked migration`: **passed — 8 passed, 0 failed**:
  - `modules::migration::tests::planner_merges_normalized_duplicate_contexts_and_groups`
  - `modules::migration::tests::planner_suffixes_preexisting_folder_and_adjusts_legacy_edge_whitespace`
  - `modules::migration::tests::planner_reports_missing_context_for_group`
  - `infrastructure::migration_integration_test::tests::migration_apply_is_atomic_verified_idempotent_and_preserves_credentials`
  - `infrastructure::migration_integration_test::tests::existing_backup_destination_blocks_apply_without_mutating_vault`
  - `infrastructure::migration_integration_test::tests::planner_suffixes_preexisting_folder_and_adjusts_legacy_edge_whitespace`
  - `infrastructure::migration_integration_test::tests::planner_reports_missing_group_and_assigns_item_to_root`
  - `infrastructure::migration_integration_test::tests::planner_merges_normalized_duplicates_and_reports_root_fallback`
- `cargo check --locked --lib`: **passed** (parallel TUI work may independently introduce warnings/errors later).
- `cargo clippy --locked --lib -- -D warnings`: **passed** at the final local run; zero owned-file matches.
- `python3 -B scripts/check-module-boundaries.py`: **passed**.
- `python3 -B scripts/check-docs.py`: **passed** (no documentation files were edited; see integration notes).
- Manual CLI smoke on a disposable file vault under `target/kavrix-test-tmp/`: `init`, `migrate preview --json`, `migrate apply --json --confirm --backup-file`, and post-apply `migrate preview --json` all succeeded. Evidence observed: payload version 1 -> 3, two planned folders, backup mode `-rw-------`, readback verified, vault revision 0 -> 1, marker present, post-apply status `alreadyMigrated`. Temporary artifacts were removed.

## Limitations, deviations, and unresolved decisions

- The migration backup is a **migration-scoped encrypted snapshot**, not the legacy/general `backup create` format and there is still no implemented restore workflow. It contains sufficient encrypted database/vault records for a future restore implementation, but rollback cannot be claimed as user-operational. This is the central deviation caused by the absent backup service.
- MongoDB behavior is service-generic through `CredentialService`, but no live MongoDB migration test was run. Only the protected local file store has automated/manual evidence.
- `migrate preview` combines the reserved inspection and dry-run operations; no separate `migration_inspect` command was added.
- The spec asked operators to choose among several folder mapping policies. The delegation pinned one fixed context->root-folder, group->child-folder derivation, so no policy option is exposed.
- Slash characters in legacy names remain literal name characters, not path separators. Control characters are already schema-invalid. NFKC/case/trim equivalence is resolved as documented above rather than left unresolved.
- Migration metadata is durable at the marker level and the original context/group/item records remain unchanged; there is no per-folder mapping table embedded in the payload beyond the marker counts/rule. The apply report contains the detailed mapping.
- TUI/Desktop exposure, restore workflow, operator documentation, compatibility matrix, feature-catalog/status updates, and unresolved-decision-register updates remain orchestrator/documentation scope. Documentation was not edited because the delegated writable scope did not include `docs/**`.
- Full repository gates, release build, audit/deny, frontend gates, and cross-platform evidence were not run for this bounded task.

## Orchestrator integration steps

1. Review the narrow additive `CredentialService` backup boundary and decide whether it should move into the future real backup service when that service is implemented.
2. Decide whether to document/support restore of `kavrix-vault-migration-backup` version 1 or replace it with the general backup format before user-facing release.
3. Update `docs/contracts/application-operations.md`, `docs/product/feature-catalog.md`, migration/data-compatibility docs, validation evidence, and unresolved decisions to reflect the CLI-only implemented scope and limitations above.
4. Run full all-target gates after parallel TUI/desktop agents settle; do not treat this handoff as release verification.
5. Consider adding a live MongoDB migration test once the transaction-capable test environment is available.

## Follow-up: embedded legacy notes migration (latest continuation)

Canonical role followed: heavyweight delegated Rust/service/CLI migration implementation agent (`heavy-task-agent`, using the Rust service boundaries in `.factory/droids/rust-agent.md` as the implementation contract).

Additional owned files changed: `src/modules/migration/mod.rs`, `src/commands/migrate/mod.rs`, `src/infrastructure/migration_integration_test.rs`, and `docs/migration/organization-migration.md`. No TUI, desktop, IPC, shared-contract, or parity-test files were changed; no commit was made.

Implemented behavior:

- Well-formed `item.notes` records become credential-attached secure notes (`credential_id` set, no folder/tag ids). Their valid freeform tags are unioned into the owning credential because attached secure notes inherit credential organization; preview/apply reports this explicitly.
- Well-formed `group.notes` records become standalone secure notes assigned to the corresponding derived group folder (root when the group mapping is unresolved). Only the note's own freeform tags become note tag ids; legacy group organizational tags are not additionally inherited onto notes.
- Mapping: title preserved or deterministic fallback for whitespace-only titles; content copied without truncation; `isSensitive` -> `sensitive`/`standard`; `isPinned` -> `pinned`; timestamps/archive state preserved; format `plain`; `sortOrder` validated as JSON numeric compatibility data then dropped because no target exists.
- Strictness: required legacy fields must exist with correct JSON types; unknown extra fields are ignored. Semantically unrepresentable notes (bad timestamps/title/content/tags, empty/control content, >100 unique tags) are per-note nonblocking conflicts; oversized content is a distinct conflict and never truncated. Original opaque embedded records are always preserved.
- Valid collision-free legacy note ids are preserved; otherwise fresh `note_` ids are generated and remapping is reported. Unarchived notes attached to deleted credentials are archived at the credential deletion timestamp with a warning to satisfy secure-note invariants.
- Marker schema was deliberately not extended with note counts because strict version-1 compatibility is safer; note outcomes are report-only. Materialization remains inside the single existing atomic mutation, with in-transaction exact content comparison and post-write secret-free length/metadata verification.

Verification evidence in this continuation:

- `cargo test --locked migration`: **11/11 passed**, including valid item/group notes, sensitivity/pin/archive flags, tagged notes, malformed/missing fields, invalid note tags, oversized content, original opaque preservation, remapped/preserved ids, deleted-credential archiving, secret-free report assertions, and idempotence.
- `rustfmt --edition 2024 --check` on owned Rust files: **passed**.
- `cargo clippy --locked --lib -- -D warnings`: **passed**. An earlier `--lib --tests` run had no owned-file findings but was blocked by unrelated out-of-scope `src/infrastructure/ipc/probe_tests.rs` findings from parallel work.
- `cargo check --locked --lib`: **passed**.
- `python3 -B scripts/check-module-boundaries.py`: **passed**.
- `python3 -B scripts/check-docs.py`: **passed**.

Remaining limitations: no new manual CLI smoke was run for notes; MongoDB migration remains untested; restore workflow remains absent; malformed/skipped notes cannot be retried after the completion marker without a future repair/re-migration workflow; full repository gates/release/audit/frontend evidence are outside this bounded scope.
