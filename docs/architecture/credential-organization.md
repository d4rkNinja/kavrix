# Credential organization architecture

**Feature IDs:** `KAV-CRED-008`, `KAV-CRED-009`, `KAV-CRED-010`  
**Status:** implemented architecture as-built documentation; verification evidence tracked in `docs/engineering/validation-evidence.md`

## Model

The user-facing organization model extends the credential aggregate with three encrypted organizational record families:

```text
Vault
├── Folder (tree, max depth 5)      # organizational label only
│   ├── Credential (optional folder_id)
│   └── SecureNote (standalone, optional folder_id)
├── TagDefinition (vault-scoped)    # stable identity, normalized uniqueness
│   └── associations: credential.tag_ids, note.tag_ids
└── SecureNote
    ├── standalone — own folder/tag organization
    └── credential-attached — inherits the credential's organization
```

Folders and tags are organizational only. The vault remains the security boundary; folders never become authorization containers, and moving/tagging a credential never changes its stable identity, field values, policies, grants, or execution references.

## Encrypted-at-rest persistence

All organization data lives inside the encrypted structured vault payload — there are no plaintext indexes, sidecar tables, browser persistence, or storage-level organization fields:

- `folders` — `LegacyFolder` wire records (`folder_` id, optional `parentId`, name, description/icon/color, sort order, revision, timestamps).
- `tagDefinitions` — `LegacyTagDefinition` wire records (`tag_` id, name, `normalizedName`, optional color, revision, timestamps).
- `secureNotes` — `LegacySecureNote` wire records (`note_` id, record version 1, optional `credentialId`/`folderId`, title, content, `contentFormat`, `sensitivity`, `tagIds`, pinned, revision, timestamps, `archivedAt`). Note content is plaintext only inside the decrypted in-memory payload.
- `items[].folderId` / `items[].tagIds` — additive association fields on credential items.
- `organizationMigration` — optional durable completion marker for the legacy organization migration (`docs/migration/organization-migration.md`).

Payload versioning is additive: any organization data (including the migration marker or item-level folder/tag associations) requires payload `version: 3`; the schema accepts versions 1–3 and rejects organization data below version 3. `deny_unknown_fields` strict parsing plus authenticated encryption mean organization records are integrity-protected exactly like credential data. Storage adapters (file or MongoDB) remain zero-knowledge: they cannot decrypt or inspect folder/tag/note content.

## Schema invariants (authenticated validation)

`validate_structured_payload` enforces, on every read and before every published mutation:

- folder ids unique and vault-scoped; parents must exist in the same payload; no self-parenting; no cycles; depth ≤ 5; normalized sibling-name uniqueness per parent (`parentId\0normalizedName` key);
- tag ids unique; `normalizedName` equals the NFKC+trim+lowercase normalization of the display name and is unique vault-wide; names pass `validate_tag` (1–64 bytes, no surrounding whitespace, no controls);
- note ids unique; record version 1; content 1 byte–1 MiB of printable text plus tab/CR/LF; format `plain`/`markdown`; sensitivity `standard`/`sensitive`;
- attached notes (`credentialId` set) must reference an existing credential, must have no `folderId` and no `tagIds` (inheritance invariant), and must be archived when their owning credential is tombstoned;
- every `folderId`/`tagId` association on items and notes resolves to an existing record in the same payload; duplicates in association lists are malformed;
- folder/tag/note ids share the vault-wide identity namespace with contexts/groups/items — collisions across families are malformed;
- resource bounds: ≤ 10,000 folders, ≤ 10,000 tag definitions, ≤ 10,000 secure notes, ≤ 100 tags per credential/note.

Because validation runs inside the mutation boundary before publication, malformed organization state cannot be written through the service API at all.

## Service boundary

```text
CLI adapters (commands/support/organization_ops.rs)
TUI (presentation/tui — OrgServices bundle)
Desktop IPC (infrastructure/ipc/organization.rs)
        │
        ▼
FolderService / TagService / NoteService / MigrationService
        │  constructed over Arc<CredentialService>; no storage, crypto,
        │  locking, or vault authentication of their own
        ▼
CredentialService::read_payload / CredentialService::mutate
        │  invocation-scoped unlock, authenticated payload re-read,
        │  full schema revalidation, revision check, re-encryption,
        ▼  expected-revision compare-and-write publication
Store port (file store with cooperating-process flock on Unix; MongoDB adapter)
```

Key properties:

1. **One transaction boundary.** Every organization mutation — including bulk credential moves (1–100 references), recursive folder removal, and tag merge/remove fan-out — executes inside the single serialized `CredentialService::mutate` closure: authoritative re-read, operation, full payload revalidation, canonical re-encryption, and one compare-and-write publication. There is no multi-document or best-effort organization write path.
2. **No duplicate business rules.** CLI, TUI, and desktop adapters map arguments and render output only; normalization, reference resolution, revision checks, confirmation gates, and inheritance rejection live exclusively in the services.
3. **Revision model.** Folders, tags, notes, and items each carry independent entity revisions checked inside the transaction (`Conflict` on mismatch); the vault revision increments exactly once per published mutation. Interface adapters typically read the current revision immediately before mutating (a convenience precondition); the authoritative check is always inside the transaction.
4. **Shared tag materialization.** `ensure_tag_ids` is the single resolve-or-create path for managed tags, used by credential create/edit, tag assignment, note create/update, and migration — input order preserved, normalized duplicates collapsed, never duplicating an existing normalized definition.
5. **Reference resolution.** Folder references accept stable id, exact name, normalized name, or `/`-separated path (fail-closed on ambiguity); tag references accept id/exact/normalized; note references accept id or exact title with optional credential scoping. All resolution happens against the freshly authenticated payload, never cached interface state.

## TUI composition

The TUI constructs its own `OrgServices` bundle (FolderService/TagService/NoteService over the same `Arc<CredentialService>` as the credential surface) in `src/commands/tui/command.rs`. Presentation state (`OrgState`: flattened tree rows, expansion set, pane focus, filters, marks) is presentation-only; every mutation dispatches through the services and reloads from authoritative state.

## Desktop composition

`DesktopOrganizationState` bundles the three services once and exposes thin `#[tauri::command]` adapters (`folder_*`, `tag_*`, `credential_move`, `credential_bulk_move`, `note_*`) with per-command least-privilege capabilities in `desktop/capabilities/default.json`. Secret-bearing note content enters through zeroizing `SecretString` transport fields; reveal/copy responses are narrow and explicit. React contracts in `desktop/frontend/src/features/organization/contracts.ts` mirror the IPC transport types.

## Known gaps

- Organization operations emit no dedicated audit events yet; the unified audit surface (`KAV-ACT-*`) remains scaffolded.
- TUI bulk moves pass `expected_revision: None` for marked credentials (details are not loaded per row); atomicity is still enforced by the transaction, but per-credential optimistic preconditions are deliberately unchecked there — recorded as a deliberate interface decision.
- Cross-process concurrency evidence for organization mutations is limited to the shared store-level machinery (flock + compare-and-write); no organization-specific concurrency matrix exists.
