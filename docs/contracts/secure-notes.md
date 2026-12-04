# Secure note contracts

**Feature IDs:** `KAV-CRED-010`  
**Operation IDs:** `OP-NOTE-001`–`OP-NOTE-008`  
**Status:** implementation contract for the implemented Rust subset. Note operations are implemented in `NoteService` (`src/modules/note/`) over the shared `CredentialService` transaction boundary with CLI, TUI, and desktop IPC adapters. Evidence is macOS engine integration plus jsdom frontend coverage only; CLI black-box, raw-IPC, cross-platform, interactive-session, and plaintext-lifetime review evidence are missing. The shared organization rules in [organization.md](organization.md) (transaction boundary, reference resolution, masked updates, revision model, error classification) apply to every operation here.

## Content and secrecy rules

1. Content is 1 byte–1 MiB of printable text plus tab/CR/LF; other control characters are rejected at service and schema level.
2. List, metadata, receipt, and error responses never carry content. Content leaves the engine only through `note_reveal_content` (explicit response) or `note_copy_content` (clipboard port, never returned to the caller).
3. Secret transport uses zeroizing `SecretString` containers end to end; CLI content input is limited to `--content-stdin`/`--content-stdin-base64` protected stdin frames — never argv.
4. `NoteMetadata` projections carry: id, optional credential/folder ids, title, format, sensitivity, resolved tag display names plus tag ids, pinned, revision, timestamps. No content, no content length, no content digest.

## Operations

### `note_create` (`OP-NOTE-001`)

```text
CreateNoteRequest {
  vault_id
  title: string                  # validate_label bounds
  content: SecretString          # bounds above
  format: "plain" | "markdown"   # default plain
  sensitivity: "sensitive" | "standard"   # default sensitive on all interfaces
  credential: CredentialReference?        # present = attached note
  folder: FolderReference?       # standalone only
  tags: [string]                 # standalone only, <= 100
  pinned: bool
}
```

Attached notes (`credential` set) reject folder/tag input with a validation error — inheritance is mandatory. The owning credential must exist and be active. Standalone notes resolve folder/tag references inside the mutation (`ensure_tag_ids` materializes missing managed definitions). Response: `NoteMutationReceipt { note_id, note_revision: 0, vault_revision }`. No confirmation required — creation exposes nothing.

### `note_list` (`OP-NOTE-002`)

Read-only, metadata-only. Filters: credential scope, folder, tag references (match-all), pinned-only, title substring query, include-archived, limit 1–100 (interfaces default to 50). Ordering: pinned first, then `updated_at` descending, then title. `note_list_for_credential` (desktop IPC command) is the credential-scoped facet of this operation, not a separate operation.

### `note_show` (`OP-NOTE-003`)

Read-only metadata for one note resolved by id or exact title (optionally credential-scoped). Title collisions across notes produce `Ambiguous` — callers must scope by credential or use the stable id.

### `note_reveal_content` (`OP-NOTE-004`)

```text
note_reveal_content(vault_id, reference, confirmed: bool) -> SecretString
```

Sensitivity gate: `sensitive` notes require `confirmed: true` (`ConfirmationRequired` otherwise); `standard` notes do not. This is the only response type permitted to carry note plaintext. Interfaces must confine rendering to explicit reveal surfaces (CLI stdout by operator choice, TUI reveal overlay, desktop ephemeral dialog state) — see `docs/security/secret-reveal.md`.

### `note_copy_content` (`OP-NOTE-005`)

Same authorization gate as reveal. Plaintext passes directly from the engine to the composed clipboard port through `CredentialService::copy_secret_text_best_effort`; it is never returned to the caller and never crosses the JavaScript boundary. `auto_clear_seconds` is a best-effort clear bounded by the clipboard contract. Platforms without a clipboard port fail typed-unsupported — never a plaintext fallback.

### `note_update` (`OP-NOTE-006`)

```text
UpdateNoteRequest {
  vault_id, reference, expected_revision: u64
  title/content/format/sensitivity/folder/tags/pinned: MaskedUpdate<…>
  confirm_sensitivity_downgrade: bool
}
```

- Title and content cannot be cleared.
- Sensitivity downgrade (`sensitive` → `standard`) requires `confirm_sensitivity_downgrade: true` (`ConfirmationRequired` otherwise); upgrades need no confirmation.
- Attached notes reject any non-`Keep` folder/tags patch (`Validation` — inheritance invariant); standalone notes may replace or clear folder/tags.
- Content replacement revalidates the content bounds; format replace accepts only `plain`/`markdown`.

### `note_set_pinned` (`OP-NOTE-007`)

Pin or unpin through the same revisioned update path (the service reads the current revision internally before applying the masked update). Pinning is presentation metadata with no security semantics.

### `note_remove` (`OP-NOTE-008`)

Requires `expected_revision` and `confirmed: true` (`ConfirmationRequired` otherwise). Removal is archival: `archived_at` is set, the revision bumps, and the note leaves default listings. There is no hard-delete or unarchive surface. Credential removal archives all attached notes in the same transaction as the credential tombstone.

## Error classification additions

Beyond the shared classes: malformed content (empty, oversize, control characters) → `Validation`; unknown format/sensitivity spellings → `Validation`; sensitivity gate or downgrade without confirmation → `ConfirmationRequired`; clipboard-less copy → typed `Unsupported`. CLI exit mapping follows `docs/contracts/error-codes.md`; the CLI reveal confirmation uses the standard interactive/`--confirm` pattern (exit 17 when declined).

## Interface mapping summary

| Operation | CLI route | Desktop IPC command | TUI action (key) |
| --- | --- | --- | --- |
| `OP-NOTE-001` | `note create` | `note_create` | `CreateNote` (`n` notes view), `CreateAttachedNote` (`Y` details) |
| `OP-NOTE-002` | `note list` | `note_list`, `note_list_for_credential` | notes view list, `ViewCredentialNotes` (`Z` details) |
| `OP-NOTE-003` | `note show` | `note_get_metadata` | notes details pane |
| `OP-NOTE-004` | `note show --reveal` | `note_reveal_content` | `RevealNote` (`r`) |
| `OP-NOTE-005` | `note copy` | `note_copy_content` | `CopyNote` (`c`) |
| `OP-NOTE-006` | `note edit`/`note rename` | `note_update` | `EditNote` (`e`), `RenameNote` (`m`), `AssignNoteFolder` (`o`), `EditNoteTags` (`t`) |
| `OP-NOTE-007` | `note pin`/`note unpin` | `note_pin`/`note_unpin` | `ToggleNotePin` (`p`) |
| `OP-NOTE-008` | `note remove` | `note_remove` | `RemoveNote` (`D`) |

