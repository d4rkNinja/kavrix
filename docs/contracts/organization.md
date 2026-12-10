# Organization contracts (folders, tags, credential moves)

**Feature IDs:** `KAV-CRED-008`, `KAV-CRED-009`  
**Operation IDs:** `OP-FOLDER-001`–`OP-FOLDER-007`, `OP-TAG-001`–`OP-TAG-008`, `OP-CRED-009`  
**Status:** implementation contract for the implemented Rust subset. Folder/tag/credential-move operations are implemented in `FolderService`/`TagService` over the shared `CredentialService` transaction boundary with CLI, TUI, and desktop IPC adapters. Evidence is macOS engine integration plus jsdom frontend coverage only; CLI black-box, raw-IPC, cross-platform, and interactive-session evidence are missing. Secure-note operations are owned by [secure-notes.md](secure-notes.md).

## Shared contract rules

1. Every operation runs inside the invocation-scoped vault unlock of `CredentialService`; a locked or cross-vault invocation fails closed (`Locked`/validation).
2. Mutations execute inside the single `mutate` transaction: authoritative payload re-read, operation, full `validate_structured_payload` revalidation, canonical re-encryption, one compare-and-write publication. Interface convenience revision reads are preconditions only; the authoritative expected-revision check is always inside the transaction.
3. References resolve against the freshly authenticated payload. Folder references: stable id, exact name, normalized name, or `/`-path. Tag references: stable id, exact name, or normalized name. Ambiguity → `Ambiguous`; absence → `NotFound`.
4. Metadata patches use `MaskedUpdate` keep/replace/clear semantics; untouched fields are never rewritten.
5. Responses are metadata-only mutation receipts: entity id, entity revision, vault revision, and affected-count triples. No secret material exists in organization records.
6. Error classification: validation failures → `CredentialError::Validation` (CLI usage class); missing/ambiguous references → `NotFound`/`Ambiguous`; revision mismatch → `Conflict`; unconfirmed destructive operations → `ConfirmationRequired`; storage/crypto/lock failures → their typed classes. CLI exit mapping follows `docs/contracts/error-codes.md` (usage 2, missing 11, confirmation 17, integrity 16).

## Folder operations

### `folder_create` (`OP-FOLDER-001`)

```text
CreateFolderRequest {
  vault_id: VaultSelector?
  parent: FolderReference?        # absent = root folder
  name: string                    # 1-256 bytes, no surrounding whitespace, no controls
  description: string?            # <= 1,024 bytes, control-free
  icon/color: string?             # <= 64 bytes each, control-free
  sort_order: u32                 # display ordering, default 0
}
```

Validation: parent must resolve; normalized sibling-name uniqueness within the parent; parent depth must be < 5 (creating a child at depth 5 would exceed the maximum). Response: `FolderMutationReceipt { folder_id, folder_revision: 0, vault_revision, affected_folders: 1, … }`. No authorization beyond vault unlock; no confirmation required.

### `folder_list` (`OP-FOLDER-002`) / `folder_tree` (`OP-FOLDER-003`) / `folder_show` (`OP-FOLDER-004`)

Read-only. `list` uses tri-state parent filtering: no filter → all folders; root filter → root folders only; parent reference → direct children. Rows sort by `(sort_order, name)`. `tree` returns the nested hierarchy from roots with the same ordering. `show` returns one `FolderDetails`: id, parent id, name, computed `/`-path, description/icon/color, sort order, live `credential_count`/`child_count`, revision, timestamps. All are secret-free.

### `folder_update` (`OP-FOLDER-005`)

```text
UpdateFolderRequest {
  vault_id, reference, expected_revision: u64
  name/description/icon/color: MaskedUpdate<string>
  sort_order: MaskedUpdate<u32>
}
```

Rename revalidates normalized sibling uniqueness; the name cannot be cleared (`Validation`). No-op updates are legal and do not increment the entity revision (canonical unchanged-comparison short-circuits publication).

### `folder_move` (`OP-FOLDER-006`)

```text
folder_move(vault_id, reference, expected_revision, new_parent: FolderReference?)
```

`new_parent` absent = move to root. Rejects: self-parenting, moving into own descendants (cycle prevention), moves where `depth(new_parent) + subtree_height(folder) > 5`, and normalized sibling-name collisions at the destination. Contents move with the folder; credential/tag associations are untouched.

### `folder_remove` (`OP-FOLDER-007`)

```text
RemoveFolderRequest {
  vault_id, reference, expected_revision
  strategy: "empty" | "move-contents-to-parent" | "move-contents-to-root" | "recursive"
  confirmed: bool
}
```

- `empty` fails validation when the folder still has child folders, active credentials, or unarchived notes.
- `move-contents-to-parent`/`move-contents-to-root` relocate child folders, credentials, and standalone notes to the target in the same transaction (revision bumps on relocated records).
- `recursive` removes the whole subtree, tombstones contained credentials (`deleted_at`, same semantics as credential removal), archives contained standalone notes and notes attached to the doomed credentials, and requires `confirmed: true` (`ConfirmationRequired` otherwise).
- Receipt counts report affected folders/credentials/notes. There is no hard delete of credential or note content.

### `credential_move` (`OP-CRED-009`)

```text
MoveCredentialsRequest {
  vault_id
  references: [CredentialReference]   # 1-100, duplicates rejected
  expected_revisions: [Option<u64>]   # positionally matched; None = unchecked (deliberate for TUI bulk marks)
  target_folder: FolderReference?     # absent = vault root
}
```

Atomic across all references inside one mutation: any resolution failure, duplicate reference, or revision conflict aborts the entire move. Only `folder_id` changes — credential identity, fields, values, metadata, policies, and grants are structurally untouched. This operation is the implemented successor of the previously deferred contract-only row; `mv` remains a rename-only compatibility adapter and is not folder movement.

## Tag operations

### `tag_create` (`OP-TAG-001`)

```text
CreateTagRequest { vault_id, name: string, color: string? }
```

Name: 1–64 bytes, no surrounding whitespace, no controls, non-empty after normalization. Normalized duplicate (NFKC+trim+lowercase) with any existing definition → validation error. Response: `TagMutationReceipt` with the new stable `tag_` id.

### `tag_list` (`OP-TAG-002`) / `tag_show` (`OP-TAG-003`)

Read-only. `list` optionally substring-filters by lowercase query over name/normalized name and sorts by normalized name. `TagDetails` adds live `usage_count` (active credentials) and `note_usage_count` (unarchived notes). Secret-free.

### `tag_update` (`OP-TAG-004`)

Masked patches for `name` and `color` with `expected_revision`. Rename revalidates normalization and duplicate prevention; the name cannot be cleared; color may be replaced or cleared (≤ 64 bytes).

### `tag_assign` (`OP-TAG-005`) / `tag_unassign` (`OP-TAG-006`)

```text
tag_assign(vault_id, credential: CredentialReference, expected_revision: u64?, tags: [string])
```

1–100 tag references per call. `assign` resolves-or-creates definitions through `ensure_tag_ids` (input order preserved, normalized duplicates collapse); `unassign` resolves without creating. Both honor the optional per-credential expected revision, deduplicate existing associations, enforce the 100-tag per-credential bound (fail closed, never drop), and no-op cleanly when nothing changes.

### `tag_merge` (`OP-TAG-007`)

```text
tag_merge(vault_id, source, target, expected_revision)  # expected_revision applies to the SOURCE definition
```

Rejects self-merge. Rewires every credential and note association from source to target deduplicated, removes the source definition, bumps the target revision — all in one mutation. Receipt reports affected credential/note counts.

### `tag_remove` (`OP-TAG-008`)

Requires `expected_revision`. When the tag is still in use (any credential or note association, including tombstoned/archived records) `confirmed: true` is required. Associations are stripped transactionally; credentials and notes themselves are never deleted by tag removal.

## Receipt semantics note

`TagMutationReceipt.tag_revision` reports the affected tag's revision after the operation: create reports `0`, update reports the post-update revision, merge reports the target's new revision, and remove reports the tag's final pre-delete revision. Assign/unassign report the first tag's id/revision only, and their `affectedCredentials` counts changed associations on the one credential — not a credential count — so interfaces derive usage from a re-read (`tag_list`/`tag_get`) rather than trusting those receipts. Interfaces must still re-read a tag's revision immediately before update/merge/remove (merge's `expectedRevision` is the source's); stale revisions fail closed as `conflict`.

## Interface mapping summary

| Operation | CLI route | Desktop IPC command | TUI action (key) |
| --- | --- | --- | --- |
| `OP-FOLDER-001` | `folder create` | `folder_create` | `CreateFolder` (`F`) |
| `OP-FOLDER-002` | `folder list` | `folder_list` | tree reload (automatic) |
| `OP-FOLDER-003` | `folder tree` | `folder_tree` | tree pane rendering |
| `OP-FOLDER-004` | `folder show` | `folder_get` | tree/details rendering |
| `OP-FOLDER-005` | `folder rename`/`folder edit` | `folder_update` | `RenameFolder` (`w`), `EditFolderDescription` (`g`) |
| `OP-FOLDER-006` | `folder move` | `folder_move` | `MoveFolder` (`G`) |
| `OP-FOLDER-007` | `folder remove` | `folder_remove` | `RemoveFolder` (`X`) |
| `OP-CRED-009` | `credential move` | `credential_move`/`credential_bulk_move` | `MoveCredentialsToFolder` (`M`)/`MoveCredentialsToRoot` (`O`) |
| `OP-TAG-001` | `tag create` | `tag_create` | `CreateTag` (`C`) |
| `OP-TAG-002` | `tag list` | `tag_list` | sidebar/picker data |
| `OP-TAG-003` | `tag show` | `tag_get` | picker/manager data |
| `OP-TAG-004` | `tag rename`/`tag edit` | `tag_update` | `RenameTag` (`W`) |
| `OP-TAG-005` | `tag assign` | `tag_assign` | `AssignTag` (`A`) |
| `OP-TAG-006` | `tag unassign` | `tag_unassign` | `UnassignTag` (`z`) |
| `OP-TAG-007` | `tag merge` | `tag_merge` | `MergeTags` (`y`) |
| `OP-TAG-008` | `tag remove` | `tag_remove` | `RemoveTag` (`x`) |

Credential/notes list filtering (`--folder`, `--include-descendants`, `--unfiled`, `--tag`, `--match-any`, `--without-tags`) is a facet of `credential_list` (`OP-CRED-003`) and `note_list` (`OP-NOTE-002`), not a separate operation.
