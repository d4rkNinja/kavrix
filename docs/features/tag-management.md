# Tag management

**Feature IDs:** `KAV-CRED-009` (primary), `KAV-CRED-010` (note tag associations)  
**Specification status:** target specification with an implemented Rust subset; verification incomplete

## Purpose and user problem

Users need flexible cross-cutting labels to find and group credentials and secure notes regardless of folder placement. Managed tags are reusable vault-scoped definitions with stable identities, so renaming or recoloring a tag updates every association at once and filtering matches exact managed identities rather than freeform text.

## Existing implementation status

Legacy 0.3.4 carries freeform per-item/per-group tag strings in the structured schema (plus a legacy TUI subset); it has no managed reusable tag definitions. The Rust implementation keeps those legacy freeform strings as compatibility display data and adds managed tag definitions as the canonical organization representation.

Rust: `TagService` (`src/modules/credential/tags/`) is implemented end to end over the shared `CredentialService` transaction boundary: create/get/list/update/assign/unassign/merge/remove, NFKC+trim+lowercase normalization with duplicate prevention, usage counts across credentials and notes, and match-any/match-all credential filtering in `credential_list` (`TagMatch`). Tag assignment materializes missing managed definitions through the single `ensure_tag_ids` path shared with credential create/edit and note tagging. All three interfaces are wired: CLI `tag *` routes and `--tag`/`--match-any`/`--without-tags` list filters, the TUI tag workflows (create/rename/remove/assign/unassign/filter/merge) with a match-any/all toggle, and the desktop tag create/edit flows over `tag_*` IPC. Verification is engine integration coverage, TUI state/palette unit tests, jsdom frontend tests, CLI black-box organization round-trip and cross-process concurrency evidence in `tests/org_parity.rs`, and raw invoke-handler IPC probes in `src/infrastructure/ipc/probe_tests.rs` (real routing, serde transport, and service enforcement under the Tauri mock runtime). Cross-platform and interactive-session evidence do not exist; live-webview ACL enforcement is unverified.

Desktop: one shared `TagEditorDialog` (create/edit: name, shared `TagColorPicker` with live preview, engine-rule name feedback) backs the organizations sidebar's Create tag header action, tag badge double-click/context-menu rename, and the tag manager's rows. The manager lists tags once — colored badge, full name, credential/note usage — behind a search box and one contextual menu per row (edit/merge/remove); merge offers a searchable target list and states affected counts before confirming, and removal states that items survive. The shared `TagPicker` keeps inline create for credential/note forms (the engine materializes unknown names on save) but takes `allowCreate={false}` on filter surfaces, so filters never invent tags; its load failures surface with retry instead of an empty list. Tag colors stay presentation-only: the editor omits `color` for "no color" on create and sends only changed fields on edit (`color`/`clearColor`), and legacy off-palette stored colors remain selectable. The TUI still has no color set/clear/display (create hardcodes none, rename keeps) — a known parity gap, not widened by the desktop redesign.

## Proposed improvements

- Sorting/grouping credentials by tag in list output is not exposed; current filtering is the implemented surface.
- No performance/benchmark evidence exists for high tag counts; synthetic benchmarks are planned.
- TUI tag color parity (set/clear/display) remains a candidate improvement.

## User journeys

1. User creates managed tag `production` once, then assigns it to many credentials; renaming it later updates the single definition.
2. User types a new tag name during credential creation or assignment; the engine resolves or creates the normalized definition transactionally (`ensure_tag_ids`).
3. User filters the credential list with two tags in match-all mode (default) or match-any mode, or shows only untagged credentials.
4. User merges a duplicate tag into the canonical one; every credential and note association is rewired to the surviving identity in one transaction.
5. User removes a tag; associations are stripped from credentials and notes but the credentials and notes themselves are preserved.

## Business rules

- Tag names are 1–64 bytes, no surrounding whitespace, no control characters. Normalization is Unicode NFKC + trim + lowercase; the display name is preserved and normalization is only a comparison key.
- Managed tag identity is the stable `tag_` id; `normalizedName` is the duplicate-prevention key, never identity. At most one definition per normalized name per vault.
- Assigning a tag reference that does not resolve creates a new managed definition inside the same mutation (input order preserved, normalized duplicates in one request collapse); unassign and filter resolution never create definitions.
- A credential carries at most 100 managed tag associations (`MAX_CREDENTIAL_TAGS`); the vault carries at most 10,000 tag definitions; oversize assignments fail closed rather than dropping tags.
- Merge rewires every credential and note association from source to target (deduplicating), removes the source definition, and requires the source's expected revision; merging a tag into itself is rejected.
- Removal of an in-use tag requires explicit confirmation; associations are stripped transactionally and never cascade into credential or note deletion.
- Tags are organizational labels only — never authorization input — and tag metadata is encrypted at rest inside the vault payload.

## Domain entities

`TagDefinition` (stable `tag_` id, vault id, name, normalized name, optional color ≤ 64 bytes, revision, timestamps), `TagDetails` (plus credential `usage_count` and note `note_usage_count`), `TagMutationReceipt` (tag/vault revisions plus affected credential/note counts), `TagMatch` (`all` default, `any`). Associations live on credential items (`tag_ids`) and secure notes (`tag_ids`) inside the encrypted payload.

## Request and response contracts

`docs/contracts/organization.md` is authoritative for `tag_create` (`OP-TAG-001`), `tag_list` (`OP-TAG-002`), `tag_show` (`OP-TAG-003`), `tag_update` (`OP-TAG-004`), `tag_assign` (`OP-TAG-005`), `tag_unassign` (`OP-TAG-006`), `tag_merge` (`OP-TAG-007`), and `tag_remove` (`OP-TAG-008`). Responses carry metadata only.

## Validation rules

- References resolve by stable id, exact display name, or normalized name; ambiguous or missing references fail closed.
- Update uses masked keep/replace/clear patches; the name can never be cleared; rename rejects normalized duplicates.
- Assign requires 1–100 tag references per call; definition updates and merges require the current expected revision; mismatches produce typed `Conflict`.
- Tag references on credentials/notes must resolve to existing definitions in authenticated schema validation; dangling or duplicate association ids are malformed.

## Permissions and security requirements

- Every operation runs inside the invocation-scoped vault unlock.
- In-use tag removal requires explicit confirmation (`ConfirmationRequired` otherwise) because it rewrites associations at scale.
- Tag operations never reveal credential or note content; usage counts are safe metadata.

## CLI, TUI, and desktop interactions

- **CLI** — `kavrix tag create|list|show|rename|edit|assign|unassign|merge|remove`; `credential list` gains repeatable `--tag`, `--match-any`, `--without-tags`; `credential create`/`add` and `credential edit` accept repeatable `--tag`; removal confirms interactively or with `--confirm`.
- **TUI** — tag operations on keys `C/W/x/A/z/T/a/y` (create/rename/remove/assign/unassign/filter-add/match-toggle/merge) plus full command-palette coverage; bulk tag operations use `v`/`V` marks.
- **Desktop** — shared TagEditor dialog for create/edit (name + color picker + live preview) from the sidebar header, badge context menu, and tag manager; searchable TagManager (row menus for edit/merge/remove, merge target search with pre-confirm counts, removal confirmation stating items survive); TagPicker with inline create on credential/note forms and `allowCreate={false}` on filters, colored chips, and visible load-failure retry; sidebar tag badges with filter/color/rename/merge/remove context menus; bulk credential tag assign/remove dialogs over `tag_*` IPC; evidence is jsdom-level plus browser-preview QA (create/recolor/merge/remove against the stateful mock), not native-webview interaction.

## Service dependencies

`TagService` is constructed over `Arc<CredentialService>` exactly like `FolderService`; filtering is implemented inside `CredentialService::list_credentials` (`tags`, `tag_match`, `without_tags` request fields). Adapters: `src/commands/support/organization_ops.rs` (CLI), `src/presentation/tui/` (TUI), `src/infrastructure/ipc/organization.rs` (desktop). No interface duplicates normalization or association rules.

## Edge cases and failure scenarios

Normalization-equivalent duplicates (`Tag` vs `tag` vs `Ｔａｇ` full-width), whitespace/case-only renames, merging into self, removing a heavily used tag, exceeding the 100-tag per-credential bound, mixed legacy freeform and managed tags on one credential, tag references surviving in archived/tombstoned credentials, and concurrent rename/merge conflicts.

## Compatibility considerations

Legacy freeform `item.tags`/`group.tags` strings are preserved byte-for-byte and remain visible in credential projections as compatibility display data; managed `tag_ids` are the canonical representation, and both surfaces are unioned in the projected `tags` display list without duplicating identical display names. Credential `--tag` inputs on create/edit/assign materialize managed definitions; freeform-only legacy tags are not converted except through the explicit `migrate` workflow (`docs/migration/organization-migration.md`). `--without-tags` filtering treats a credential as untagged only when both freeform and managed associations are empty.

## Acceptance criteria

- `TagService` is the single business owner; normalization and duplicate prevention are enforced in the service and the authenticated schema.
- Merge/remove are atomic across all affected credentials and notes in one vault mutation.
- Filtering matches managed identities exactly; no substring or case-insensitive matching of associations.
- Positive, negative, conflict, and boundary tests exist at the engine level before interface verification is claimed.

## Test scenarios

Engine integration coverage (`src/infrastructure/credential_integration_test.rs::managed_tags_normalize_assign_filter_merge_and_preserve_credentials`) exercises normalization, duplicate prevention, assign/unassign, merge rewiring, usage preservation, and filtering, and `src/infrastructure/ipc/probe_tests.rs` covers raw `tag_create`/`tag_assign` routing, locked-vault, and cross-vault denial. CLI black-box organization round-trip and cross-process concurrency evidence live in `tests/org_parity.rs`. Frontend coverage includes TagPicker interaction (add/create-string/duplicates/remove/backspace, no-create filters, 64-byte limit, load-failure retry), TagEditor/TagManager dialogs (create with/without color, duplicate/whitespace/length feedback, changed-fields-only edits, clearColor, legacy off-palette colors, manager search, merge/remove confirmations with counts), organization context-menu routing, and organization/note service contract tests in jsdom. Still missing: TUI dispatch-path tests for tag color (no color surface exists), high-count performance evidence, and non-Windows platform evidence beyond the recorded macOS/Windows runs.
