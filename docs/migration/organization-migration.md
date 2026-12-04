# Legacy organization migration (implemented workflow)

**Feature IDs:** `KAV-DATA-008` (primary), `KAV-CRED-008`/`KAV-CRED-009` (target organization model)  
**Operation IDs:** `OP-DATA-012`/`OP-DATA-013` (combined in `migrate preview`), `OP-DATA-014` (`migrate apply`)  
**Status:** implemented for the CLI on the protected local file store with macOS integration and manual-smoke evidence. Not verified: MongoDB migration runs, cross-platform behavior, restore workflow, TUI/desktop exposure. This document is authoritative for implemented behavior; `docs/migration/credential-model-migration.md` remains the target specification.

## What the migration does

The migration converts legacy Context → Service(group) → Item organization into the Folder/Credential model, converts freeform legacy tags into managed tag definitions, and copies well-formed legacy embedded notes into unified secure notes. It is additive organization/note derivation only: it never rewrites credential fields, values, template bindings, history, identifiers, or timestamps. Original context/group/item records — including every original embedded note record, whether migrated or skipped — remain preserved as opaque compatibility data inside the encrypted payload.

### Mapping rules (fixed rule `context-service-folder-v1`)

1. Every legacy project context becomes a root folder; every legacy group/service becomes exactly one child folder below its context folder. The authenticated legacy schema has no deeper nesting, so there is no depth-3+ hierarchy to flatten; the depth-2 shape is asserted by construction.
2. Normalization-equivalent duplicates (NFKC+trim+lowercase) — duplicate contexts at root or duplicate groups within one context — merge into one organizational folder. Credentials are never merged, dropped, or duplicated.
3. Pre-existing folders are never reused (ownership is ambiguous before migration); deterministic `name (2)`, `name (3)` sibling suffixes are allocated instead, Unicode-boundary-truncated only enough to fit inside the 256-byte folder name bound. Collisions and resolutions appear in the conflict report.
4. Legacy names with surrounding whitespace (unrepresentable in folder names) are trimmed only for the folder display name; original records are unchanged; a `legacyNameAdjusted` warning is reported.
5. Freeform item tags become managed tag definitions. Tags on the legacy group are inherited onto every member item because groups become folders and folders have no tag semantics — the only faithful preservation in the target model. Normalized duplicates merge into one definition; existing normalized managed definitions are reused; existing managed `item.tag_ids` are preserved and unioned. Exceeding the 100-tag per-item or vault resource bounds is blocking, never silently dropped.
6. Ambiguous/missing legacy group/context references assign affected credentials to root with explicit conflicts (`missingGroupSkippedToRoot`/`missingContextSkippedToRoot`, warning severity). Group notes whose group cannot produce a folder are likewise standalone root notes. In production reads malformed references normally fail earlier in payload validation; the root fallback is defense-in-depth for planner-visible inconsistency.
7. Pre-existing item folder assignments are replaced by the deterministic legacy-group mapping — migration is authoritative once confirmed — and are shown as preview conflicts first (`existingFolderAssignmentReplaced`). Existing managed tag ids are never replaced.
8. Slash characters in legacy names remain literal name characters, not path separators.
9. A well-formed legacy note embedded in an item becomes a **credential-attached secure note**: `credential_id` is the owning credential id, while `folder_id` and `tag_ids` remain empty because the secure-note engine requires attached notes to inherit organization from their credential.
10. A well-formed legacy note embedded in a group becomes a **standalone secure note** assigned to the folder derived from that group. Groups become folders, and folders cannot own notes in the credential sense; this is the documented organizational mapping. If the group mapping is unresolved, the standalone note is assigned to root.
11. Legacy note `isSensitive` maps to secure-note sensitivity `sensitive` when true and `standard` when false; `isPinned` maps to `pinned`; `createdAt`, `updatedAt`, and optional `archivedAt` are preserved; `content_format` is always `plain` because legacy embedded notes had no markdown concept. `sortOrder` has no secure-note equivalent and is intentionally dropped after type validation. This loss is explicit here rather than hidden in a per-note conflict because ordering is presentation metadata with no target field.
12. Freeform tags on the group note itself become managed tag ids on the standalone secure note through the same normalization/materialization path as item tags. The legacy group's organizational tags are not additionally inherited onto group notes: they are already inherited onto member credentials, and treating them as note classification would invent metadata not present on the legacy note. Freeform tags on item notes cannot be stored on credential-attached secure notes; they are unioned into the owning credential's managed tag set and reported with `itemNoteTagsMergedIntoCredential`. The attached note itself receives no tag ids.
13. Valid legacy note ids are preserved as secure-note ids when they satisfy the engine's opaque-id grammar and are collision-free in the vault-wide id namespace. Otherwise a fresh `note_` id is generated and `legacyNoteIdRemapped` reports the remapping. No content or plaintext value appears in migration output.
14. If the owning credential is already deleted but the legacy note is not archived, the copied attached note is archived at the credential's deletion timestamp and `deletedCredentialNoteArchived` is reported. This is required by the secure-note engine invariant that notes attached to deleted credentials must be archived; the original embedded record remains unchanged.

### Embedded-note strictness policy

The authoritative legacy embedded-note shape is the legacy `noteSchema` object with required fields `id`, `title`, `content`, `isSensitive`, `isPinned`, `tags`, `sortOrder`, `createdAt`, and `updatedAt`, plus optional `archivedAt`. Migration accepts objects when every required field is present with the correct JSON type and ignores unknown extra fields, matching forward-compatible legacy evolution. `sortOrder` may be any JSON number because it is only validated then dropped.

A note is **unmigratable** — skipped as a per-note warning conflict while the rest of migration proceeds — when any required field is missing/wrongly typed or when a correctly typed value cannot be represented without loss in a secure note. This includes noncanonical timestamps, titles longer than 256 bytes or containing control characters, empty/control-character content, content over 1 MiB (`oversizedLegacyNote`), invalid freeform tags, or more than 100 normalized-unique tags. Invalid note tags are not dropped silently because that would lose classification data; skipping the note preserves the original record opaquely. No single malformed note blocks migration. Vault-wide secure-note resource bounds remain blocking because partial materialization would violate atomic planning.

Empty or whitespace-only titles are an explicit exception: they are representable with deterministic fallback title `Migrated note <owner-id> <index>` and are reported as `legacyNoteTitleFallback`. Content is never truncated or sanitized to fit; oversized or otherwise invalid content is always a conflict and the note is skipped.

### What migration does not do

- It does not erase, rewrite, or reinterpret original embedded note records. Notes that are malformed or otherwise unmigratable remain available only as preserved opaque compatibility data; there is no repair workflow.
- It does not preserve embedded-note ordering (`sortOrder`) or migrate any markdown concept, because neither exists in the target/legacy models respectively.
- It does not change, rebind, or reinterpret policies, grants, execution references, or the vault execution policy.
- It is not a general backup/restore, export, or format-conversion tool.

## Commands

### `kavrix migrate preview [--vault <id>] [--json]`

Read-only combined inspection and dry-run (the separate `migration_inspect` command was not added — preview covers both). Emits the deterministic plan: source payload version; context/group/item counts; planned folders (with keys, parents, legacy source ids, base/final names, suffix flags); planned tags (normalized/display names, reuse-vs-create, occurrences); per-item wiring (target path, derived tags, inherited and item-note tag counts, replaced/missing flags); secret-free per-note plans (source owner/index/legacy id, final title, content byte count, sensitivity/pin/archive state, target folder or credential inheritance, tag disposition, id-preservation decision, and fallback flags); the full conflict list with severities and optional per-note subjects; and the resolution rules. A vault already carrying the completion marker reports `alreadyMigrated` with no plan.

### `kavrix migrate apply --backup-file <path> [--vault <id>] [--confirm] [--json]`

Applies the migration. Requirements, in order:

1. The vault must not already carry the marker (`AlreadyMigrated` refusal — application is idempotent by refusal, never by re-mutation).
2. `--backup-file` is mandatory. Before any mutation, a migration-scoped encrypted snapshot is written: the authenticated database/vault records as canonical JSON (`format: kavrix-vault-migration-backup`, version 1) to a create-only owner-only (`0600`) protected file, read back bounded, byte-compared, and reparsed/compared against both encrypted document models. Verification failure removes the artifact best-effort and blocks migration. An existing destination path blocks the apply without touching the vault.
3. Explicit confirmation: `--confirm` non-interactively, or an interactive prompt that includes the planned context/group/item scope and conflict/blocking counts. Declining exits `CONFIRMATION_REQUIRED` (17).
4. Application re-plans the freshly authenticated payload inside exactly one `CredentialService::mutate` closure: folder creation, tag materialization, item wiring, secure-note copying, payload version transition to 3, completion assertions, and marker publication are one revision-checked compare-and-write mutation. Blocking conflicts abort before mutation.
5. Post-migration verification re-reads authoritative storage and checks: item count/ordered ids, per-item field counts, item/group non-organizational metadata equality (only `folder_id`/`tag_ids` may differ — those are the intended additive changes), preservation of embedded item/group note counts, exact folder assignments, exact tag assignments, created folder/tag records, exact secure-note ownership/metadata/content lengths/tag ids, and marker presence. In-transaction completion assertions compare copied secure-note content exactly against the source embedded record before publication; post-write reporting retains only byte lengths so reports remain secret-free. Any failure exits with an integrity error (`SecurityIntegrityFailure`, 16).

JSON output is structured, control-sanitized, and secret-free in both commands. Note content is never emitted.

### The completion marker

`organizationMigration` inside the encrypted payload: `version: 1`, `rule: context-service-folder-v1`, `status: complete`, source payload version, canonical migration timestamp, and bounded counts (contexts/groups/items, created/reused tags, created folders, root-assigned items). Presence requires payload version 3, makes preview report `alreadyMigrated`, and makes apply refuse. The marker is completion evidence only — not a rollback record — and never stores decrypted values.

The marker schema was **not** extended with note counts. Its version-1 serde schema is intentionally strict; adding fields visible to older readers would create a compatibility hazard, while changing required fields would invalidate already-migrated payloads. Note counts and per-note outcomes are therefore report-only evidence in preview/apply output.

## Backup format limitation (important)

The migration backup is a **migration-scoped encrypted snapshot**, not the legacy/general `backup create` format, and **there is no implemented restore workflow**. It contains sufficient encrypted database/vault records for a future restore implementation, but rollback cannot be claimed as user-operational. Operators must understand: the backup proves pre-migration state existed and was captured intact; restoring from it is not yet possible through any shipped command. This is the central deviation caused by the still-scaffolded general backup service (`KAV-DATA-005`).

## Conflict vocabulary

| Kind | Severity | Meaning |
| --- | --- | --- |
| `mergedDuplicateContext` / `mergedDuplicateGroup` | warning | normalization-equivalent legacy units merge into one folder |
| `existingFolderSuffixed` | informational | pre-existing folder collision; deterministic ` (n)` suffix allocated |
| `legacyNameAdjusted` | warning | surrounding whitespace trimmed for the folder display name only |
| `duplicateTagMerged` | informational | normalization-equivalent freeform tags merge into one definition |
| `existingTagReused` | informational | existing managed definition reused, no duplicate created |
| `existingFolderAssignmentReplaced` | warning | pre-existing item folder assignment is authoritatively replaced |
| `missingGroupSkippedToRoot` / `missingContextSkippedToRoot` | warning | unresolvable legacy reference; credential/root standalone note assigned to root, never dropped |
| `invalidLegacyTag` | blocking | validated legacy item/group tag invalid after normalization; migration blocked until repaired |
| `tagLimitExceeded` | blocking | would exceed the 100-tag per-item bound after credential union |
| `resourceLimitExceeded` | blocking | would exceed vault folder/tag/secure-note resource bounds |
| `malformedLegacyNote` | warning | one embedded note is missing/wrongly typed or semantically unrepresentable; only that note is skipped and preserved opaquely |
| `oversizedLegacyNote` | warning | one embedded note exceeds the secure-note 1 MiB content bound; never truncated |
| `legacyNoteTitleFallback` | informational | empty/whitespace title replaced with deterministic fallback title |
| `legacyNoteIdRemapped` | informational | legacy note id invalid or colliding; fresh secure-note id generated |
| `itemNoteTagsMergedIntoCredential` | informational | item-note freeform tags unioned into owning credential because attached notes cannot own tags |
| `deletedCredentialNoteArchived` | warning | unarchived note on deleted credential archived at credential deletion timestamp to satisfy engine invariants |

## Verification evidence (as recorded in the implementation handoff)

- `cargo test --locked migration`: 11/11 passed — pure planner tests (duplicate merging, suffix allocation, whitespace adjustment, missing references) plus file-store integration tests: atomic/verified/idempotent apply with credential preservation, existing-backup-destination blocking, root fallback assignment, well-formed item/group note conversion including sensitivity/pin/archive flags and tags, malformed-note and invalid-tag per-note nonblocking conflicts, oversized-note conflict without truncation, original embedded-note preservation, secret-free reporting, deleted-credential archive invariant handling, and post-apply idempotent state.
- Earlier manual CLI smoke on a disposable file vault under `target/kavrix-test-tmp/`: init → `migrate preview --json` → `migrate apply --json --confirm --backup-file` → post-apply preview. Observed: payload version 1 → 3, two planned folders, backup mode `-rw-------`, readback verified, vault revision 0 → 1, marker present, post-apply status `alreadyMigrated`. That smoke predates embedded-note migration and is organizational evidence only.
- Full repository gates, release build, audit/deny, and frontend gates were not run for this bounded scope; no live MongoDB migration test exists (service-generic through `CredentialService`, but unproven).

## Deviations from the target migration specification

1. The target spec (`docs/migration/credential-model-migration.md` section 8) requires operators to choose among several folder mapping policies. The implementation pins exactly one fixed mapping (context → root folder, group → child folder); no policy option is exposed.
2. `migrate preview` combines inspection and dry-run; no separate `migration_inspect` command exists.
3. The backup is migration-scoped with no restore path (above).
4. TUI and desktop have no migration surface; the workflow is CLI-only.
5. Unified secure notes are copied inside the organization migration rather than exposed as a separate note-migration command. Original embedded records remain opaque compatibility data after copying.

## Compatibility notes

- Payload version 3 is additive-organization data; vaults without organization data remain valid at versions 1–3, and older clients enforcing lower versions cannot read migrated vaults (one-way door) — see `docs/migration/data-compatibility.md`.
- Legacy embedded notes are preserved opaquely after migration even when successfully copied. A skipped note is therefore not data loss, but it is also not available through unified secure-note commands until a future repair/re-migration workflow exists; because the completion marker prevents re-application, operators should inspect preview conflicts before confirming.
- CLI evidence covers the protected local file store. MongoDB behavior is service-generic but untested; live transaction-capable evidence is required before any MongoDB claim.
