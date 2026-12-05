# Credential contracts

**Feature IDs:** `KAV-CRED-001` through `KAV-CRED-014`  
**Operation IDs:** `OP-CRED-001` through `OP-CRED-015` and `OP-CRED-018`; template operations are owned by [templates.md](templates.md)  
**Status:** target application contract plus a partially implemented subset. `modules::credential::CredentialService` now implements structured credential CRUD/list/show/rename/duplicate/remove, custom-field add/update/remove/reorder, masked keep/replace/clear updates, reveal/copy policy enforcement, the 16-template built-in registry with details and draft validation, typed unsupported user-template persistence, vault listing, an exact-name duplicate report, and structured legacy path resolution, with CLI leaf routes, the Ratatui TUI, and typed desktop IPC adapters. Evidence is macOS-only unit/integration subsets and the full gate sweep is pending rerun after recent core fixes; nothing here is release or cross-platform verification evidence. Sections below remain the target contract; the "Current Rust implementation status" section records the implemented subset, its bound deltas, and its limits. Legacy behavior is evidence only for the pinned legacy implementation.

## Ownership and persistence boundary

`modules::credential::CredentialService` is the single business owner for credential lifecycle, template application, custom-field mutation, duplicate handling, history orchestration, and credential-level validation. CLI, TUI, desktop, import/export, migration, backup/recovery, and future adapters must invoke this service or a narrower port exposed by it. Interface adapters must not open vault storage, project legacy payloads, evaluate authorization, merge conflicts, or implement credential validation themselves.

The user-facing model is:

```text
Vault
└── Credential
    └── Field
```

The persistence model is a projection onto the authenticated legacy structured item payload inside the same encrypted vault/database container. There is no second credential engine, credential database, template database, synchronization engine, or interface-specific persistence path. Internal legacy `projectContexts`, `groups`, and `items` are compatibility structure only:

- one user-facing credential projects to exactly one legacy structured `item` record;
- the credential's stable `CredentialId` is the legacy item ID when the payload carries one;
- internal groups are not folders, user-facing services, authorization containers, or reusable template catalogs;
- template-owned field definitions are carried by the internal group's legacy `template.fields`, and their values are stored in the item's `templateValues` array;
- user-added custom field definitions and values are stored in the item's `itemFields` and `itemValues` arrays;
- `item.templateId` and `item.templateVersion` must continue to match the owning internal group's embedded legacy template exactly, as required by the legacy structured payload invariant;
- legacy flat v2 vaults remain compatibility input/migration evidence. New simplified credential behavior targets structured item payloads rather than a parallel flat engine.

Folders were originally contract-only; the organization subset is now implemented and owned by [organization.md](organization.md): `FolderService` provides create/list/tree/show/update/move/remove plus atomic credential moves. This contract's load-bearing restrictions stand: folders remain optional organizational labels, never security containers, and legacy context/service groups are never presented as folders or authorization containers. Folder authorization inheritance is not approved behavior.

## Deliberate credential-name uniqueness rule

The simplified target model rejects duplicate active credential names vault-wide. This is deliberate, even though legacy structured payloads enforce active item-title uniqueness only within each legacy group.

For this contract, an active credential is an item whose `deletedAt` marker is absent. Archived-but-retained items still occupy their names unless a later explicit archive/deletion contract says otherwise. Name comparison is exact and case-sensitive after the input normalization rules below. Uniqueness is a usability and ambiguity-control invariant only; it does not make a name a security identity. Policies, grants, snapshots, execution references, and migration mappings continue to bind stable credential/field identity wherever the format carries it.

Consequences:

1. Create, rename, import, restore, migration-apply, and compatibility-projection mutations must check every active item in the vault inside the same transaction/revision boundary that performs the write.
2. A duplicate active name is rejected even when the existing credential is in a different internal group, has a different template, or would project to a different optional folder.
3. Existing legacy vaults may already contain cross-group duplicates. Reads may render a duplicate warning where safe, but name-based security-sensitive resolution must fail closed. Mutation through the simplified model must not silently merge, rename, overwrite, or choose one duplicate.
4. Deleted/tombstoned names may be reused only as new credential identities. Reuse must not resurrect archived grants, deleted-policy bindings, snapshots, or ownership of the prior credential. If legacy path-based references to the old name still exist, creation must reject the reuse or require an explicit approved remapping path; silent rebinding is forbidden.
5. `/` in a legacy flat credential name remains data, not a folder separator.

## Core conceptual types

These schemas are interface-neutral conceptual types. Rust implementations may use narrower zeroizing representations, but must preserve the cardinality, secrecy, and validation meaning.

```text
CredentialOperationContext {
  profile: ProfileSelector?              # interface routing/default resolution
  vault: VaultSelector                   # typed VaultId after service resolution
  session: SessionSelector?              # precise session model remains planned
}

CredentialSelector = one of {
  credentialId: CredentialId             # preferred stable identity
  activeName: CredentialName             # convenience exact active-name lookup
  legacyItemPath: LegacyItemPath         # compatibility-only context/service/item input
}

CredentialRevision = nonnegative integer
VaultRevision = nonnegative integer

CredentialSummary {
  credentialId: CredentialId
  vaultId: VaultId
  name: CredentialName
  template: CredentialTemplateReference
  folderId: string?                      # implemented organization association; see organization.md
  tags: Tag[]
  favorite: boolean
  archivedAt: Timestamp?
  deletedAt: Timestamp?
  createdAt: Timestamp
  updatedAt: Timestamp
  credentialRevision: CredentialRevision
  vaultRevision: VaultRevision?
  expiresAt: Timestamp?
  rotationIntervalDays: integer?
  lastRotatedAt: Timestamp?
  lastVerifiedAt: Timestamp?
  fieldPreview: RedactedFieldSummary[]   # never includes sensitive plaintext
  noteCount: SafeCount
  hasArchivedFields: boolean
  projectionWarnings: SafeWarning[]
}

CredentialDetail = CredentialSummary plus {
  fields: RedactedFieldDetail[]
  notes: RedactedNoteSummary[]
  compatibility: {
    legacyItemPath: LegacyItemPath?
    flatProjectionVisible: boolean
    structuredReference: exact canonical reference metadata when available
  }
}
```

`CredentialDetail.fields` is redacted by default. Sensitive values are represented only as state/type/metadata and a redaction marker. Plaintext is confined to the explicit reveal response defined in [credential-fields.md](credential-fields.md). Non-sensitive values may be returned only according to the field contract and interface redaction rules.

`CredentialTemplateReference` contains the built-in template key/version when one is known, plus `origin: "builtin" | "legacy-custom" | "unknown"`. Legacy embedded templates that do not match the authoritative built-in registry remain compatibility data; they do not become user-defined reusable templates.

Conflict vocabulary is explicit and narrow:

- `duplicatePolicy` controls semantic active-name collisions. The simplified create/rename target supports `"reject"`; automatic merge, overwrite, or winner selection is not valid.
- `expectedVaultRevision` is optional optimistic concurrency input for creation. Whether it is present or absent, the service still uses authoritative compare-and-write/locking and never merges client-side state.
- `overwritePolicy` is valid only in operations that name overwrite behavior directly, such as generation-into or import. It is never a general credential-create policy.

## Operation contracts

### Shared mutation requirements

Unless an operation is explicitly read-only:

1. the service resolves the vault and authenticates/unlocks it through the owning vault/session boundary;
2. interface-supplied names/paths are resolved to stable IDs before mutation;
3. validation completes before decryption of secret field values for write processing;
4. the authoritative vault payload is re-read inside the transaction/locking boundary;
5. expected credential/vault revisions and the vault-wide duplicate-name invariant are rechecked inside that boundary;
6. the whole credential mutation is applied atomically with any required internal group/template projection update;
7. the response is redacted and includes the new item revision plus safe storage revision metadata when available.

### `credential_create_simple` (`OP-CRED-001`)

Compatibility-oriented flat name/value creation.

```text
CredentialCreateSimpleRequest {
  context: CredentialOperationContext
  name: CredentialName
  value: secret input
  duplicatePolicy: "reject"
  expectedVaultRevision: VaultRevision?
}
```

Response:

```text
CredentialMutationResult {
  credential: CredentialSummary
  created: true
  compatibilityProjection: "legacy-flat-default" | "structured"
}
```

The operation creates one credential with one sensitive value field through the legacy-compatible default projection. It never overwrites an existing active credential. Empty-value handling must preserve the legacy flat representation (`empty` state) where that compatibility path requires it; simplified template creation may use stricter template rules.

### `credential_create_structured` (`OP-CRED-002`)

Unified built-in-template creation.

```text
CredentialCreateStructuredRequest {
  context: CredentialOperationContext
  name: CredentialName
  template: CredentialTemplateSelector
  templateValues: FieldValueAssignment[]
  customFields: CustomFieldInput[]
  tags: Tag[]?
  notes: NoteInput[]?
  expiration: ExpirationMetadata?
  rotation: RotationMetadata?
  folderPath: unsupported deferred input
  duplicatePolicy: "reject"
  expectedVaultRevision: VaultRevision?
}
```

The service validates the selected built-in template through [templates.md](templates.md), validates field values through [credential-fields.md](credential-fields.md), creates or reuses the encapsulated internal legacy group projection as needed, and writes exactly one item in the same vault mutation. Create/edit accept an optional folder reference resolved inside the same vault mutation (see [organization.md](organization.md)); a folder reference that does not resolve fails closed. Unknown template keys, user-supplied reusable template definitions, and mismatched template versions fail validation/unsupported-type checks.

Response is `CredentialMutationResult` with redacted summaries. Secret input is never echoed.

### `credential_list_search` (`OP-CRED-003`)

```text
CredentialListSearchRequest {
  context: CredentialOperationContext
  query: {
    text: string?
    tags: Tag[]?
    tagMode: "all" | "any"
    templateKeys: TemplateKey[]?
    includeArchived: boolean default false
    includeDeleted: boolean default false
  }
  sort: "name" | "updatedAt" | "createdAt" | "template"
  order: "ascending" | "descending"
  page: bounded cursor page
}
```

Response:

```text
CredentialListResult {
  credentials: CredentialSummary[]
  nextCursor: opaque cursor?
  truncated: boolean
  warnings: SafeWarning[]
}
```

Credential summaries carry expiration metadata (`expiresAt` when present) so list interfaces can render expiration indicators without decrypting field values. Search and sort are local service operations over authenticated vault data. Sensitive plaintext is never used as a response-search result or rendered merely because it matched. Pagination bounds are mandatory. If duplicate active names or malformed projection state are detected, the response may include safe warnings only when the operation can remain read-only and complete; security-sensitive resolution still fails closed.

### `credential_show` (`OP-CRED-004`)

```text
CredentialShowRequest {
  context: CredentialOperationContext
  credential: CredentialSelector
  includeArchivedFields: boolean default false
  includeArchivedNotes: boolean default false
}
```

Returns `CredentialDetail` masked by default. It is not a reveal operation and must not include sensitive plaintext, ciphertext, item keys, or enough error detail to create an unlock oracle.

### `credential_edit` (`OP-CRED-007`)

```text
CredentialEditRequest {
  context: CredentialOperationContext
  credential: CredentialSelector
  expectedCredentialRevision: CredentialRevision
  mutations: nonempty ordered list of CredentialMutation
}

CredentialMutation = one of {
  setTags { tags }
  setFavorite { favorite }
  setExpiration { expiration }
  setRotation { rotation }
  upsertCustomField { definition, value }       # itemFields/itemValues only
  setFieldValue { field, value }                # template or custom value only
  archiveCustomField { field }                  # archives definition/value
}
```

All mutations in one request succeed or fail together. Template definitions are not editable through this operation. Custom-field semantics are owned by [credential-fields.md](credential-fields.md). Editing must not change `CredentialId`, template identity, stable field IDs, policy/grant bindings, snapshots, or legacy compatibility identity. A type or sensitivity change is not an in-place edit; it requires the explicit archive/recreate path defined in the field contract.

### `credential_rename` (`OP-CRED-008`)

```text
CredentialRenameRequest {
  context: CredentialOperationContext
  credential: CredentialSelector
  expectedCredentialRevision: CredentialRevision
  nextName: CredentialName
}
```

Rename changes only the display label and compatible timestamps/revision. It enforces vault-wide active-name uniqueness and never changes stable credential/field IDs or silently rewrites policies, grants, or stored canonical references. Because legacy canonical `field:` references embed context/service/item/field names, rename can invalidate or later rebind name-based references if handled carelessly. The operation must preserve a documented compatibility alias or fail with a typed conflict when live path-based authority would be silently invalidated or rebound. The stable-ID execution-reference syntax remains an unresolved decision; implementation must not choose a convenience rebinding behavior.

### `credential_move` (`OP-CRED-009`)

Folder-oriented moves are deferred. The target request shape is reserved:

```text
CredentialMoveRequest {
  context: CredentialOperationContext
  credential: CredentialSelector
  expectedCredentialRevision: CredentialRevision
  targetFolder: FolderPath
}
```

This operation is implemented by `FolderService::move_credentials` — atomic bulk moves of 1–100 credentials inside the single vault mutation; see [organization.md](organization.md). Legacy context/service migration or internal projection maintenance is not a user-facing folder move and must not expose folders as security containers.

### `credential_remove` (`OP-CRED-010`) and `credential_permanently_remove` (`OP-CRED-011`)

```text
CredentialRemoveRequest {
  context: CredentialOperationContext
  credential: CredentialSelector
  expectedCredentialRevision: CredentialRevision
  confirmation: required for destructive modes
}
```

For the simplified target model, `credential_remove` is a non-permanent tombstone: it sets the item's `deletedAt` marker inside the same vault mutation and retains the record and authenticated history until permanent removal. Exact legacy compatibility adapters may preserve the legacy structured public behavior, which hard-removes item, attachment, history, and snapshot references; they must not relabel that behavior as restorable archival. Therefore the response must state the actual disposition:

```text
CredentialRemoveResult {
  credentialId
  disposition: "tombstoned" | "legacy-hard-deleted"
  credentialRevision: CredentialRevision?
}
```

`credential_permanently_remove` requires explicit operator confirmation, re-evaluates references to policies/grants/history/attachments, and states what is irretrievably removed. It must never silently resurrect or rebind grants and must fail closed when reference inspection is incomplete. Unifying exact legacy hard-delete command behavior with the simplified tombstone model is a compatibility decision outside this contract.

### `credential_duplicate_check` (`OP-CRED-012`)

Read-only inspection that reports, without merging:

- duplicate active display names across the vault;
- duplicate names involving archived/tombstoned credentials that could confuse recreation;
- duplicate projected flat names;
- collisions between flat names and canonical structured `field:` references;
- legacy cross-group duplicate titles that cannot satisfy the target uniqueness invariant;
- slash-containing names that look path-like but are legacy flat names.

```text
CredentialDuplicateCheckResult {
  status: "clear" | "conflicts"
  conflicts: RedactedDuplicateConflict[]
  inspectedCredentialCount: SafeCount
  truncated: boolean
}
```

Conflict entries expose safe stable IDs and redacted labels only. The operation never merges, renames, deletes, or selects a winner.

### History operations (`OP-CRED-013` through `OP-CRED-015`)

```text
CredentialHistoryListRequest {
  context, credential, page bounded to the compatibility limit
}

CredentialSnapshotShowRequest {
  context, credential, snapshot: SnapshotSelector
}

CredentialSnapshotRestoreRequest {
  context
  credential: CredentialSelector
  snapshot: SnapshotSelector
  expectedCredentialRevision: CredentialRevision
  confirmation: explicit restore confirmation
}
```

History responses are redacted. Snapshot restore writes the authenticated snapshot content as a fresh current item revision; it does not rewind the vault revision, delete later history, restore grants, or make older-client compatibility guarantees. Legacy retention bounds remain 100 snapshots per item and 10,000 snapshots per vault where the structured v2 format applies. Corrupted binding, missing authentication, retention inconsistency, or mismatched item/group/vault identity fails closed.

### `credential_generate_into` (`OP-CRED-018`)

```text
CredentialGenerateIntoRequest {
  context: CredentialOperationContext
  credential: CredentialSelector
  field: FieldSelector
  expectedCredentialRevision: CredentialRevision
  generator: PasswordGeneratorSpec | TokenGeneratorSpec
  overwritePolicy: "reject" | "explicit-overwrite"
}
```

Generated material is written directly into the target field through the credential mutation transaction. The response is redacted metadata, not the generated secret. Generation does not bypass field type, sensitivity, template/custom placement, duplicate, authorization, or revision validation. `explicit-overwrite` must be interface-visible and is never inferred from a mere rerun.

## Validation invariants

1. `CredentialName` is trimmed, non-empty, at most 256 UTF-16 code units for legacy-compatible writes, and rejects C0/C1/DEL control characters for new simplified writes. Compatibility reads may encounter legacy names that do not satisfy the simplified target exactly; those names are preserved as data but remain unsafe for ambiguous resolution.
2. Typed IDs use the legacy opaque identifier shape: 1–128 characters, beginning with ASCII alphanumeric and otherwise ASCII alphanumeric/`.`/`_`/`~`/`-`. Malformed IDs reject before lookup.
3. Vault, profile, session, credential, field, template, snapshot, note, tag, pagination, and timestamp inputs are validated in the order required by [validation.md](validation.md).
4. Tags are bounded to the legacy item schema: at most 256 tags, each trimmed, non-empty, and at most 128 UTF-16 code units. Exact duplicate tags reject for new simplified writes; legacy duplicate tags are compatibility data and are not silently reinterpreted.
5. Field counts, note sizes, metadata dates, history counts, template versions, and payload versions must match the owning legacy-compatible schemas. Unknown structured payload versions fail closed.
6. Input JSON rejects duplicate keys where prohibited, unknown enum variants, malformed UTF-8/base64/canonical encodings, trailing ambiguity, and control-active content.
7. Mutations that would make the payload fail legacy structured invariants are rejected before publication. Examples include item/group vault mismatch, item/template mismatch, duplicate field stable keys, dangling related-item/attachment references, and snapshot binding mismatch.
8. Name-based resolution selects active, non-deleted credentials only. Zero matches produce missing; multiple matches produce ambiguity; deleted or malformed projection state never becomes a fallback match.
9. Secret values arrive only through approved masked prompts, protected files, native keychain integration when it exists, or documented bounded stdin/typed IPC frames. They are never accepted as ordinary positional arguments, option values, shell environment convenience input, or examples.

## Revision and concurrency contract

Process-local state is not synchronization. The encrypted vault payload and its storage revision are authoritative.

- Existing-credential mutations require `expectedCredentialRevision`. The service re-reads the item inside the storage transaction/lock and compares the current item revision. A mismatch is `CREDENTIAL_REVISION_CONFLICT`; no field-level merge is attempted.
- Vault writes use backend compare-and-write on the exact vault revision/digest or a cross-process lock plus equivalent exact publication boundary. Legacy evidence maps storage conflicts to the datastore-failure class.
- Creation has no existing item revision, so it requires explicit duplicate rejection and may carry `expectedVaultRevision`; it must still perform compare-and-write inside the vault transaction. Concurrent creations of different names may serialize only when the backend can prove no lost update; otherwise the second writer receives a typed conflict.
- Multi-field edits are atomic at the credential mutation boundary. Concurrent field edits to the same credential do not merge.
- Responses include the new item revision. Vault/database revision metadata may be included only as safe opaque numeric metadata; ciphertext, anchors, keys, and internal authenticated bytes are not response data.
- Read operations may render data that becomes stale immediately afterward, but mutation and secret-release decisions must re-read authoritative state at decision time.

## Masking, reveal, copy, and authorization summary

List, search, show, template inspection, history, duplicate-check, error, audit, and progress outputs are redacted by default. Sensitive field plaintext is available only through `credential_reveal_field`; clipboard transfer is available only through `credential_copy_field`. Both operations are owned by [credential-fields.md](credential-fields.md) and require evaluation before decryption/release.

Field `revealPolicy`, `copyPolicy`, and `reauthenticationPolicy` are enforceable target constraints, not display hints. Explicit deny rules, expired/revoked/exhausted grants, malformed authority, deleted targets, ambiguous identity, or unavailable evaluator state deny. Copy uses a platform clipboard adapter only where available and never falls back to printing the secret.

## Cancellation and ambiguity behavior

1. Cancellation before secret release or storage publication produces no successful partial result and zeroizes in-memory secret input on a best-effort basis.
2. Cancellation after plaintext reveal/copy cannot undo terminal, scrollback, clipboard, screen-capture, or user exposure. The operation must report what release state is known rather than pretending cancellation erases it.
3. Cancellation before mutation commit leaves no active credential mutation. Temporary plaintext must not be written to disk.
4. Cancellation or failure after compare-and-write submission but before the outcome is known is `CREDENTIAL_AMBIGUOUS_COMMIT`. The caller must re-read/reconcile authoritative storage. Automatic rollback is forbidden when it could overwrite a concurrent committed mutation.
5. A mutation is success only after the required publication boundary is known to commit and any required readback/authentication succeeds. Otherwise it is cancelled, conflict, incomplete, ambiguous, storage failure, or integrity failure.
6. Ambiguous names, malformed references, duplicate projections, contradictory overwrite flags, multiple input channels, and unknown template/field state fail closed.

## Typed error categories and stable external mapping

The following are target typed detail categories. They are not new process exit codes. CLI process output continues to use the stable envelope and exit classes in [error-codes.md](error-codes.md); interface adapters may expose typed details where their contracts support them.

| Typed category | Meaning | Stable external class/exit |
| --- | --- | --- |
| `CREDENTIAL_VALIDATION` | malformed/bounded/contradictory input | `USAGE_ERROR` / 2 |
| `CREDENTIAL_NOT_FOUND` | vault, credential, field, snapshot, or required object missing | `CREDENTIAL_MISSING` / 11 |
| `CREDENTIAL_AMBIGUOUS_REFERENCE` | user-supplied selector resolves to multiple active objects | `USAGE_ERROR` / 2 |
| `CREDENTIAL_DUPLICATE_ACTIVE_NAME` | create/rename/migration would violate vault-wide uniqueness | `USAGE_ERROR` / 2 |
| `CREDENTIAL_UNSUPPORTED` | deliberately unsupported/deferred capability such as user-defined template persistence | `UNCLASSIFIED_FAILURE` / 1 until the external error contract gains a precise unsupported class |
| `CREDENTIAL_AUTHENTICATION` | unlock/authentication failure | `AUTHENTICATION_FAILED` / 10 |
| `CREDENTIAL_AUTHORIZATION_DENIED` | policy/grant/field authority denies release/use | `AUTHORIZATION_DENIED` / 12 |
| `CREDENTIAL_GRANT_INVALID` | grant missing/expired/exhausted/revoked/malformed | `GRANT_INVALID` / 13 |
| `CREDENTIAL_CONFIRMATION_REQUIRED` | required explicit confirmation absent or declined | `CONFIRMATION_REQUIRED` / 17 |
| `CREDENTIAL_CANCELLED` | operator cancellation before a proven commit/release outcome | `CONFIRMATION_REQUIRED` / 17 |
| `CREDENTIAL_REVISION_CONFLICT` | expected item/vault revision mismatch or compare-write conflict | `DATASTORE_FAILURE` / 15 |
| `CREDENTIAL_AMBIGUOUS_COMMIT` | publication outcome uncertain | `DATASTORE_FAILURE` / 15 |
| `CREDENTIAL_STORAGE` | backend/protected-file/datastore failure | `DATASTORE_FAILURE` / 15 |
| `CREDENTIAL_INTEGRITY` | authentication, rollback, corrupt payload, binding, or schema-integrity failure | `SECURITY_INTEGRITY_FAILURE` / 16 |
| `CREDENTIAL_INTERNAL` | unexpected invariant failure after safe validation | `UNCLASSIFIED_FAILURE` / 1 |

`UNIMPLEMENTED` remains a temporary Phase 1 development-preview failure for routes with no implementation. It must not be reused as the permanent product error for deliberately unsupported template lifecycle operations or clipboard behavior.

## Current Rust implementation status

The shared `CredentialService` (`src/modules/credential/`) is the single business owner wired by `bootstrap` for CLI, TUI, and desktop adapters. The implemented service surface:

- `unlock`/`lock`/`status`: invocation-scoped owner access. Unlock re-reads the profile registry, opens the passphrase-protected owner key file (passphrase length 16 bytes–1 MiB), verifies the database owner slot, the vault catalog, and the payload, then stores only secret-free routing state on the service instance. There is no OS-keychain session, no persisted session token, and no cross-process session; `lock` drops that state. Vault selection uses an explicit vault id, the profile default, or the single-vault case; multiple candidates without a selector fail ambiguous.
- `create_credential`, `get_credential_details`, `get_credential_metadata`, `list_credentials`, `update_credential` (masked keep/replace/clear for name/description/tags/expiration/rotation plus ordered field-value updates), `rename_credential`, `remove_credential` (non-permanent `deletedAt` tombstone requiring the exact current name as confirmation), `duplicate_credential` (requires explicit authorization and clears attachment references on the copy rather than rebinding them), `add_field`, `update_field`, `remove_field` (custom fields only; removal archives into `archivedFieldValues` with reason `user-archived`), and `reorder_fields` (a complete active-key ordering applied within the template/custom storage partitions).
- `reveal_field` and `copy_field`: field `copyable`/`copyPolicy`/`revealPolicy` are evaluated before release on every call; sensitive fields enforce `revealPolicy` (`never` denies, `confirm` requires explicit confirmation). The explicit legacy `empty` state is revealable as a typed empty value; copying an empty value is typed unsupported. `copy_field` writes only through the injected `ClipboardPort`; without a composed platform adapter it fails typed unsupported and never falls back to printing. `reauthenticationPolicy` is stored and projected but is **not yet evaluated** — there is no session-reauthentication or policy/grant evaluator, so `always`/`after-lock` are currently metadata, not enforced gates (see `docs/security/secret-reveal.md`).
- Templates: `list_templates`, `template_details`, and `validate_template_draft` over the immutable 16-entry built-in registry in `src/modules/credential/templates.rs`; `create_template`/`update_template`/`remove_template` fail closed with `UnsupportedTemplatePersistence`. Draft validation is side-effect-free and additionally enforces that the `custom` template requires at least one inline custom field, that template plus custom fields stay within the active field bound, and that custom field keys may not shadow template keys.
- `list_vaults` and `duplicate_name_report` (exact active-name matches only — a narrower read than the full `OP-CRED-012` conflict report this contract targets).
- `CredentialReference` resolution by opaque id, exact active name (zero matches → not found, multiple → ambiguous), or structured `context`/`service`/`item` names.

Mutation and concurrency behavior actually implemented: every mutation re-reads and re-authenticates the authoritative vault payload, revalidates the full structured payload before writing, checks the item revision precondition and the vault-wide active-name uniqueness inside the same boundary, bumps the vault revision by exactly one, and publishes through `store.update_vault` compare-and-write on the expected revision. The file store additionally holds a cooperating-process `<data-file>.lock` flock for each storage read/check/publish sequence on Unix, while the runtime mutation boundary holds `<data-file>.transition.lock` across the commit and revision-anchor publication. On non-Unix platforms lock acquisition is unsupported and file-backed mutation fails closed as a storage-class error rather than risking a lost update. A store result classified ambiguous locks the invocation state instead of retrying.

Implemented bound deltas versus the target text below (recorded here rather than silently reconciled): names are validated as 1–256 bytes without surrounding whitespace and reject Unicode control characters; tags are at most 100 entries of 1–64 bytes each; new simplified writes enforce at most 100 combined template+custom active fields per credential; serialized field values are bounded at 4 MiB and text-like values at 1 MiB before persistence; multi-value inputs accept 1–1,000 elements while the legacy payload validator still accepts up to 10,000; archived field values are bounded at 10,000. The UTF-16-code-unit ceilings and per-class 1,000-field bounds in the invariants below remain the target contract wording pending an explicit reconciliation decision.

Interface wiring actually present:

- **CLI:** `kavrix add|get|ls|list|edit|remove|rm|mv|has|view`; `kavrix credential create|list|show|edit|rename|duplicate|remove` and `credential field add|list|get|edit|remove`; `kavrix template list|show|validate` plus typed-unsupported `template create|edit|duplicate|remove`; hidden `kavrix vault list|status`; and structured `item create|list|show|rename|remove` and `field set|list|get|remove` adapters. Secret input is limited to `--passphrase-stdin`, `--database-url-stdin`/`--mongo-uri-stdin`, and the command frames `--value-stdin`, `--value-stdin-base64`, `--values-stdin`, `--definition-stdin`, consumed in that order; plaintext secret arguments are rejected and unsupported routing overrides fail closed. `item history list|show|restore` are wired to the authenticated history service; `context *`, `service *`, and `stats` still delegate to the fail-closed `UNIMPLEMENTED` path; modern `note *` organization routes are implemented (the legacy-shaped `note add` adapter remains fail-closed — see `docs/migration/command-compatibility.md`).
- **TUI:** `kavrix tui` is a credential-manager Ratatui surface over the same service (list/search, details, template-picker create, field add/update, reveal overlay, clipboard copy, duplicate, tombstone remove, idle lock). It does not yet expose rename, field removal/reorder, or metadata editing.
- **Desktop:** typed `credential_*` and `template_*` Tauri IPC commands in `src/infrastructure/ipc/credential.rs` behind per-command capabilities, consumed by `desktop/frontend/src/features/credentials/`; `template_create`/`template_update`/`template_remove` return the typed unsupported outcome.

Not implemented in this slice: `credential_permanently_remove` (`OP-CRED-011`), history/snapshot operations (`OP-CRED-013` through `OP-CRED-015`), `credential_generate_into` (`OP-CRED-018`), the full `OP-CRED-012` conflict report, policy/grant-evaluator integration for reveal/copy, reauthentication enforcement, and MongoDB-backed credential evidence. Folder operations (`OP-CRED-009`/`OP-FOLDER-*`), tags (`OP-TAG-*`), and secure notes (`OP-NOTE-*`) are implemented in the organization/secure-note services and documented in [organization.md](organization.md) and [secure-notes.md](secure-notes.md). Evidence so far is macOS-only unit/integration/jsdom subsets; the full gate sweep must be rerun after the recent core fixes before any verification claim.

## Interface availability

| Interface | Target availability | Current factual state |
| --- | --- | --- |
| CLI | Credential lifecycle, duplicate/history/template inspection, generation-into, reveal where explicitly requested; copy only when a documented platform clipboard adapter exists | Implemented subset: `add`/`get`/`ls`/`list`/`edit`/`remove`/`rm`/`mv`/`has`/`view`, the `credential`/`template` namespaces, hidden `vault list|status`, and `item`/`field` structured adapters all dispatch to `CredentialService`; `credential field get --copy` uses the platform clipboard adapter when composed. `folder`/`tag`/`note`/`credential move`/`migrate` organization routes are implemented over the organization services. History, generate-into, permanent remove, and `context`/`service` management remain deferred or fail closed. |
| TUI | Guided list/search/show/edit/history/reveal/copy workflows over the same service | Implemented subset: `kavrix tui` credential manager covers list/search/show/create/field add+update/reveal/copy/duplicate/remove over `CredentialService` with masked rendering and idle lock; macOS unit evidence only, no interactive-session or full-parity verification. |
| Desktop | Typed IPC forms/list/detail/history/reveal/copy workflows over the same service | Implemented subset: `credential_*`/`template_*` typed IPC plus the React credentials workspace; jsdom and raw-IPC probe evidence only, no visual/packaging/non-macOS verification. History IPC does not exist. |

Equivalent requests must produce equivalent validation, authorization, revision, and error outcomes. Interface convenience validation is non-authoritative.

## Non-goals and deferred boundaries

- No second credential/template engine, database, daemon, synchronization service, or interface-specific repository.
- No user-defined reusable template persistence or lifecycle; see [templates.md](templates.md).
- No folder authorization inheritance or folder-as-security-container behavior; folder CRUD/movement is implemented as organization-only data per [organization.md](organization.md).
- No stable-ID execution-reference syntax decision; the unresolved decision in `rules/00-source-of-truth.md` remains open and legacy `field:` references remain compatibility data.
- No TOTP code generation, SSH/cloud authentication workflow, certificate validation workflow, or attachment lifecycle merely because corresponding field types or metadata exist.
- No collaboration, sharing, hosted cloud synchronization, enterprise RBAC, or multi-user conflict merging.
- No guarantee of complete memory, terminal, clipboard, webview, swap, crash-artifact, allocator, or child-process erasure. Residual copies follow the security documentation.

## Acceptance and test-plan requirements for implementation

Before any credential operation is marked implemented or verified, evidence must include positive and negative tests for legacy structured payload projection, `templateValues`/`itemFields` separation, vault-wide duplicate rejection across internal groups, exact-name ambiguity, malformed/corrupt payload fail-closed behavior, revision conflicts, concurrent writers, cancellation before/after publication, redacted output plaintext-canary scans, authorization denial before decryption, history binding/retention, template validation, custom-field archival, and interface equivalence. MongoDB claims require real transaction-capable integration evidence; platform clipboard/keychain claims require native platform evidence. Mocks and compile checks are not verification.
