# Folder management

**Feature IDs:** `KAV-CRED-008` (primary), `KAV-CRED-002` (credential move), `KAV-CRED-009`/`KAV-CRED-010` (organization filtering and note folder assignment)  
**Specification status:** target specification with an implemented Rust subset; verification incomplete

## Purpose and user problem

Users need to organize growing vaults into a hierarchical folder structure without learning the legacy Context/Service/Item internals. Folders are optional organizational labels: they group credentials and standalone secure notes for browsing and filtering, they are not security containers, and they never change authorization outcomes.

## Existing implementation status

Legacy 0.3.4 has no folder concept; organization is the mandatory context/service hierarchy. Legacy compatibility migration of that hierarchy into folders is implemented separately as the `migrate` workflow (`KAV-DATA-008`; see `docs/migration/organization-migration.md`).

Rust: `FolderService` (`src/modules/credential/folders/`) is implemented end to end over the shared `CredentialService` mutate/read transaction boundary: create/get/list/tree/update/rename/move/remove plus atomic bulk credential moves (`move_credentials`, 1–100 references). Hierarchy invariants — maximum depth 5, no cycles, no self-parenting, no cross-vault references, normalized sibling-name uniqueness — are enforced both by the service and by authenticated payload validation. Folder deletion supports four explicit strategies (`empty`, `move-contents-to-parent`, `move-contents-to-root`, `recursive`); recursive removal tombstones contained credentials and archives contained/attached notes rather than plaintext-hard-deleting them. All three interfaces are wired: CLI `folder *` routes plus `credential move` and `--folder`/organization list filters, the Ratatui TUI three-pane tree layout with folder operations and bulk moves, and the desktop organization sidebar with drag-and-drop, pickers, dialogs, and context menus over `folder_*`/`credential_move`/`credential_bulk_move` IPC. Verification is macOS engine integration coverage, TUI state/palette unit tests, jsdom frontend tests, CLI black-box organization round-trip and cross-process concurrency evidence in `tests/org_parity.rs`, and raw invoke-handler IPC probes in `src/infrastructure/ipc/probe_tests.rs` (real routing, serde transport, and service enforcement under the Tauri mock runtime). Cross-platform and interactive-session evidence do not exist; live-webview ACL enforcement is unverified. See `docs/product/feature-catalog.md` and `docs/engineering/validation-evidence.md` for the evidence register.

## Proposed improvements

- TUI tree navigation below 140 columns currently falls back to picker-driven folder operations without a visible tree; a modal tree overlay for narrow terminals is a documented candidate.
- Drag-and-drop multi-selection and tree arrow-key navigation on desktop remain polish gaps (single-row drag with keyboard/menu "Move" alternatives exists today).
- No performance/benchmark evidence exists for large trees; synthetic large-tree benchmarks are planned.
- Folder-scoped policy or authorization inheritance is deliberately absent and must not be introduced without an explicit security decision.

## User journeys

1. Beginner creates credentials without folders; nothing forces folder use.
2. Advanced user creates `Work` with nested `Work/Clients/Acme` (depth 3 of 5 maximum) and files credentials into them.
3. User moves a credential between folders atomically; the credential's stable identity, fields, policies, and grants are untouched because only `folder_id` changes.
4. User removes a folder, explicitly choosing whether contents move to the parent, move to the root, or are recursively archived.
5. User filters the credential list by folder (optionally including descendants) or shows only unfiled credentials.

## Business rules

- Folders are organizational labels only. They are not authorization containers; moving a credential must never broaden, narrow, or rebind policies, grants, or execution references.
- Maximum nesting depth is 5 levels, enforced at creation, at move time (depth of new parent plus subtree height), and by authenticated schema validation.
- Sibling folder names are unique after normalization (Unicode NFKC + trim + lowercase). The display name is preserved; normalization is a comparison key only.
- A folder cannot be its own parent or a descendant of itself; folder IDs are unique within the vault-wide identity namespace shared with contexts/groups/items/tags/notes.
- Folder references resolve by stable id, exact name, normalized name, or `/`-separated path; ambiguous or missing references fail closed (`Ambiguous`/`NotFound`). `/` inside one path segment is not representable because `/` is the path separator; folder names may otherwise contain any non-control characters.
- Folder deletion strategies: `empty` fails when the folder has children, credentials, or notes; `move-contents-to-parent`/`move-contents-to-root` relocate child folders, credentials, and standalone notes; `recursive` removes the whole subtree, tombstones contained credentials (same `deletedAt` semantics as credential removal), archives contained standalone notes and notes attached to doomed credentials, and requires explicit confirmation.
- Credential moves are atomic across 1–100 references inside the single vault mutation: duplicates in the reference list are rejected, optional per-credential expected revisions are honored, and all-or-nothing compare-and-write applies.
- Folders belong to exactly one vault; cross-vault references are structurally impossible because resolution happens inside the authenticated single-vault payload.

## Domain entities

`Folder` (stable `folder_` id, optional `parent_id`, name, description, icon, color, sort order, revision, timestamps), `FolderPath` (presentation string joined with `/`), `FolderTreeNode`, `FolderRemoveStrategy`, `FolderMutationReceipt` (folder/vault revisions plus affected folder/credential/note counts), `MoveCredentialsRequest`/`MoveCredentialsReceipt`. Wire records live inside the encrypted structured vault payload (`folders` array, payload version 3); see `docs/architecture/credential-organization.md`.

## Request and response contracts

`docs/contracts/organization.md` is authoritative for the typed requests, validation, revision/conflict behavior, error classification, and authorization requirements of `folder_create` (`OP-FOLDER-001`), `folder_list` (`OP-FOLDER-002`), `folder_tree` (`OP-FOLDER-003`), `folder_show` (`OP-FOLDER-004`), `folder_update` (`OP-FOLDER-005`), `folder_move` (`OP-FOLDER-006`), `folder_remove` (`OP-FOLDER-007`), and `credential_move` (`OP-CRED-009`). Responses carry metadata only; folders contain no secret material.

## Validation rules

- Name: 1–256 bytes, no surrounding whitespace, no control characters, non-empty after normalization.
- Description ≤ 1,024 bytes, icon ≤ 64 bytes, color ≤ 64 bytes, all control-free.
- Update uses masked keep/replace/clear patches; the name can never be cleared.
- Mutations require the entity's current expected revision inside the transaction; mismatches produce typed `Conflict`.
- Every mutation revalidates the full structured payload before publication; malformed hierarchy (cycles, depth violations, dangling parents, duplicate sibling keys) fails closed.

## Permissions and security requirements

- Every operation runs inside the invocation-scoped vault unlock; there is no folder operation that bypasses vault authentication.
- Recursive folder removal requires explicit confirmation (`ConfirmationRequired` otherwise) because it archives credentials and notes at scale.
- Folder metadata is encrypted at rest inside the vault payload; no plaintext folder index may be introduced.
- Audit/evidence: organization mutations are currently not separately audited beyond the generic vault mutation path; the unified audit surface remains scaffolded (`KAV-ACT-*`).

## CLI, TUI, and desktop interactions

- **CLI** — `kavrix folder create|list|tree|show|rename|edit|move|remove` and `kavrix credential move <name> --folder <f>|--root`; `credential list` gains `--folder`, `--include-descendants`, `--unfiled`; removal confirms interactively or with `--confirm`/`--recursive`. JSON output is redacted metadata. See `docs/cli/cli-commands.md`.
- **TUI** — three-pane layout (tree/list/details) at width ≥ 140 columns with two-pane fallback below; tree navigation `j/k/h/l/Enter`, folder operations on keys `F/w/g/G/X`, credential moves `M/O` with `v`/`V` marks, folder filtering `f/U/u`; every action is also reachable from the command palette.
- **Desktop** — organization sidebar folder tree with expand/collapse, inline rename, folder move dialog, drag-and-drop credential rows onto folder rows (plus root drop), right-click context menus, and the shared deletion-strategy dialog over `folder_*`/`credential_move`/`credential_bulk_move` IPC; evidence is jsdom-level only.

## Service dependencies

`FolderService` is constructed over `Arc<CredentialService>` and performs every read/mutation through `CredentialService::read_payload`/`mutate`; storage, cryptography, locking, vault authentication, and compare-and-write remain owned by `CredentialService`. CLI adapters live in `src/commands/support/organization_ops.rs`, TUI wiring in `src/presentation/tui/`, desktop adapters in `src/infrastructure/ipc/organization.rs`. No interface duplicates folder business rules.

## Edge cases and failure scenarios

Depth-limit rejection at creation/move, cycle and self-parent rejection, descendant-move rejection, normalized sibling duplicates (including case/whitespace-only differences), path-resolution ambiguity, folder removal while non-empty under the `empty` strategy, recursive removal of deep subtrees, expected-revision conflicts from concurrent editors, credentials referencing removed folders (prevented transactionally), and legacy vaults without any folder data (empty tree, unfiled credentials).

## Compatibility considerations

Folders are additive payload-version-3 data; vaults without organization data remain valid at versions 1–3, and payloads carrying organization data require version 3. Older clients that enforce lower payload versions cannot read migrated/organized vaults — the one-way-door behavior documented in `docs/migration/data-compatibility.md`. The legacy context/service-to-folder mapping is owned by the migration workflow in `docs/migration/organization-migration.md`, not by runtime reinterpretation: internal legacy groups are never presented as folders.

## Acceptance criteria

- `FolderService` is the single business owner; CLI/TUI/desktop adapters cannot bypass validation, revision checks, or the transaction boundary.
- Hierarchy invariants hold inside the authenticated payload schema, not only in service code.
- Recursive deletion never plaintext-hard-deletes credentials or notes; archival semantics match credential removal.
- Positive, negative, conflict, and boundary tests exist at the engine level before interface verification is claimed.

## Test scenarios

Engine integration coverage (`src/infrastructure/credential_integration_test.rs::folder_hierarchy_movement_filtering_and_removal_are_atomic`) exercises hierarchy creation, depth/cycle/duplicate rejection, atomic credential moves, filtering, and removal strategies. Required but missing: CLI black-box route coverage, raw desktop-IPC probes, TUI dispatch-path tests, cross-process concurrency matrix, large-tree performance evidence, and non-macOS platform evidence.
