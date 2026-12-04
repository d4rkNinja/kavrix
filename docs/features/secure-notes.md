# Secure notes management

**Feature IDs:** `KAV-CRED-010` (primary), `KAV-CRED-008`/`KAV-CRED-009` (note folder/tag organization)  
**Specification status:** target specification with an implemented Rust subset; verification incomplete

## Purpose and user problem

Users need encrypted free-text storage both alongside credentials (recovery procedures, environment-specific instructions) and standalone (runbooks, keys-in-progress, operational notes) with the same masking discipline as credential fields: hidden by default, revealed only through explicit authorization, never rendered into lists or logs.

## Existing implementation status

Legacy 0.3.4 ships per-item notes inside the item aggregate (`note list|add|show|remove` with `--context`/`--service`; archived rather than hard-deleted; `--sensitive` masking and `--pin` support). Legacy has no standalone vault-level notes and no markdown format concept.

Rust: `NoteService` (`src/modules/note/`) implements the unified secure-note model end to end over the shared `CredentialService` transaction boundary: standalone and credential-attached notes, plain/markdown formats, sensitive-by-default classification with explicit reveal/copy authorization, revisioned masked updates, sensitivity-downgrade confirmation, pinning, bounded 1 MiB content, and archival removal. Credential deletion archives attached notes in the same transaction. All three interfaces are wired: CLI `note create|list|show|edit|rename|pin|unpin|copy|remove` (legacy-shaped `note add` remains fail-closed `UNIMPLEMENTED`), the TUI notes view with a multiline editor, reveal overlay, and clipboard copy, and the desktop secure-notes screen plus credential-detail attached-notes section over `note_*` IPC. Verification is macOS engine integration coverage, TUI state/palette/editor unit tests, jsdom frontend tests, CLI black-box organization round-trip evidence in `tests/org_parity.rs` (including six-process concurrent note-mutation evidence), and raw invoke-handler IPC probes in `src/infrastructure/ipc/probe_tests.rs` exercising real command routing, serde transport deserialization, and service enforcement under the Tauri mock runtime. Cross-platform and interactive-session evidence do not exist; live-webview ACL enforcement is not covered by mock-runtime probes.

Legacy item-embedded notes (`item.notes` opaque records) are preserved byte-for-byte through every mutation but are not projected into the unified note model; no migration of embedded legacy notes into secure notes exists yet. This is recorded in `docs/migration/organization-migration.md`.

## Proposed improvements

- Migration of legacy item-embedded notes into unified secure notes is not implemented; notes created by legacy clients remain opaque compatibility data.
- Attached notes currently inherit organization implicitly; a projected read-only folder/tag display for attached notes in list output is a candidate enhancement, not implemented behavior.

## User journeys

1. User creates a standalone sensitive note `on-call runbook` with markdown content; it is masked everywhere and revealable only after explicit confirmation.
2. User attaches a note to the `prod-database` credential; the note inherits the credential's organization and cannot be independently filed or tagged.
3. User copies note content to the clipboard; plaintext passes only through the authorized copy path inside Rust and auto-clear is best-effort.
4. User edits a sensitive note; the interface requires explicit authorization before content is loaded into the editor, and the save is a revision-checked masked update.
5. User removes a note; it is archived (not hard-deleted) and disappears from default listings.
6. User removes a credential; its attached notes are archived in the same transaction.

## Business rules

- Ownership is exactly one of: standalone (vault-scoped, optional folder + managed tags) or credential-attached (`credential_id` set). Attached notes inherit organization from their credential: the engine rejects direct folder/tag mutation on attached notes at create and update time, and authenticated schema validation makes attached notes with folder/tag data malformed.
- Content is 1 byte–1 MiB of printable text plus tab/CR/LF only; other control characters are rejected. Format is `plain` or `markdown`; sensitivity is `standard` or `sensitive` (default sensitive on every interface).
- Sensitive notes require explicit confirmation for every reveal/copy (`ConfirmationRequired` otherwise). Downgrading sensitivity from sensitive to standard requires explicit `confirm_sensitivity_downgrade`.
- Title and content can never be cleared; updates are masked keep/replace/clear patches requiring the current expected revision.
- Pinning is presentation ordering metadata (pinned first, then updated-at descending), not a security property.
- Removal is archival (`archived_at` timestamp) with explicit confirmation; there is no hard-delete path and no unarchive surface.
- Note references resolve by id or exact title, optionally scoped by credential; duplicates produce `Ambiguous` and interfaces must scope or use ids.
- Markdown is data, never executable: no interface renders HTML, executes scripts, or loads external resources for note content. Desktop preview is safe-by-construction React rendering without `dangerouslySetInnerHTML`; TUI/CLI render sanitized text only.

## Domain entities

`SecureNote` (stable `note_` id, vault id, optional `credential_id`, optional `folder_id`, title, content, `content_format`, `sensitivity`, `tag_ids`, pinned, revision, timestamps, `archived_at`), `NoteMetadata` (secret-free projection), `NoteReference` (id-or-title plus optional credential scope), `NoteFormat`, `NoteSensitivity`, `NoteMutationReceipt`. Wire records live in the encrypted payload `secureNotes` array (record version 1, payload version 3).

## Request and response contracts

`docs/contracts/secure-notes.md` is authoritative for `note_create` (`OP-NOTE-001`), `note_list` (`OP-NOTE-002`), `note_show` (`OP-NOTE-003`), `note_reveal_content` (`OP-NOTE-004`), `note_copy_content` (`OP-NOTE-005`), `note_update` (`OP-NOTE-006`), `note_set_pinned` (`OP-NOTE-007`), and `note_remove` (`OP-NOTE-008`). List/metadata responses are secret-free; content appears only in the explicit reveal response or the CLI `note show --reveal` output channel.

## Validation rules

- Title: `validate_label` bounds (non-empty, bounded, control-free); content bounds as above; tag count ≤ 100 per note; list limit 1–100.
- Vault resource bound: at most 10,000 secure notes per vault in authenticated schema validation.
- Mutations require the note's current expected revision; mismatches produce typed `Conflict`.
- Creating an attached note with folder/tag input, or updating an attached note's folder/tags, is a validation error — inheritance is mandatory.
- Reveal/copy of standard notes does not require confirmation; sensitive notes always do.

## Permissions and security requirements

- Every operation runs inside the invocation-scoped vault unlock; note content exists in plaintext only inside the decrypted payload in memory.
- Reveal and copy are the only operations that project content out of the engine, and only after the sensitivity gate; copy routes through `CredentialService::copy_secret_text_best_effort` so plaintext never returns to the caller or crosses into JavaScript.
- Note titles, formats, sensitivity labels, and counts are metadata; they are not treated as secret but remain inside the encrypted payload at rest.
- CLI `note show --reveal` prints or JSON-emits plaintext only after confirmation — terminal exposure is the operator's explicit choice, consistent with the field-reveal contract.

## CLI, TUI, and desktop interactions

- **CLI** — `kavrix note create <title>` reads content exclusively through `--content-stdin`/`--content-stdin-base64` protected frames (never argv); `list` filters by `--credential`/`--folder`/`--tag`/`--pinned`/`--query`/`--include-archived`/`--limit`; `show --reveal` gates on confirmation; `edit` supports content replacement frames, `--new-title`, `--format`, `--sensitivity` with `--confirm-downgrade`, `--folder`/`--clear-folder`, `--tag`/`--clear-tags`; `rename`, `pin`/`unpin`, `remove` complete the surface.
- **TUI** — `N` toggles the notes view; notes-view keys `n/e/m/r/c/p/D/o/t/u` (create/edit/rename/reveal/copy/pin/remove/folder/tags/clear-filter); details-mode `Y` creates an attached note and `Z` views the credential's notes; reveal renders only inside the reveal overlay; editing a sensitive note passes through an explicit authorization confirmation before content loads into the editor. The editor is a zeroizing grapheme-safe multiline editor: arrow/Home/End/Ctrl+Home/Ctrl+End and word-level cursor movement, mid-buffer insertion and deletion, soft wrapping with vertical scrolling, shift-arrow selection where the terminal reports it, bounded coalescing undo/redo (Ctrl+Z/Ctrl+Y), bracketed paste where supported, unsaved-change discard protection, Ctrl+T plain/markdown format toggle, Ctrl+P safe styled-text markdown preview, Ctrl+S save, Esc cancel.
- **Desktop** — top-level secure-notes screen (list/folder+tag filters/editor/reveal/copy/pin/remove with confirmation dialogs) and the attached-notes section embedded in credential details; markdown preview is React-safe; context menus mirror every workflow; evidence is jsdom-level only.

## Service dependencies

`NoteService` is constructed over `Arc<CredentialService>`; clipboard copying delegates to `CredentialService::copy_secret_text_best_effort` (composed `ClipboardPort`) after disclosure authorization. Tag materialization shares the single `ensure_tag_ids` path. Adapters: `src/commands/support/organization_ops.rs` (CLI), `src/presentation/tui/` (TUI), `src/infrastructure/ipc/organization.rs` (desktop).

## Edge cases and failure scenarios

Duplicate titles across standalone and attached notes (ambiguous resolution), content at exact 0/1 MiB boundaries, control-character smuggling, markdown content containing HTML/script-like text (stored as inert data, rendered as text), sensitivity downgrade without confirmation, attached-note organization mutation attempts, archival of notes whose credential is tombstoned (schema requires attached notes of deleted credentials to be archived), concurrent edit conflicts, and clipboard-less platforms (typed unsupported, never a plaintext fallback).

## Compatibility considerations

Legacy `note` command shapes (`note list <item> --context … --service …`, positional `<item>` first) are intentionally not preserved for the unified surface: the implemented `note` routes are simplified additions with different positional semantics, and the legacy-shaped `note add` adapter remains fail-closed `UNIMPLEMENTED` rather than silently misrouting. This deviation is recorded in `docs/migration/command-compatibility.md`. Legacy embedded item notes remain opaque preserved data; see `docs/migration/organization-migration.md` for the unmigrated-notes limitation.

## Acceptance criteria

- `NoteService` is the single business owner; content never appears in list/metadata/error output.
- Attached-note inheritance is enforced by both the service and authenticated schema validation.
- Reveal/copy authorization precedes content projection on every interface.
- Markdown is rendered as inert text in every interface; no HTML execution path exists.

## Test scenarios

Engine integration coverage (`src/infrastructure/credential_integration_test.rs::secure_notes_are_unified_masked_revisable_and_credential_scoped`) exercises standalone/attached creation, inheritance rejection, reveal confirmation, sensitivity downgrade, pinning, revisioned updates, archival, and credential-deletion archiving. Required but missing: interactive terminal-session evidence for the editor, plaintext-lifetime review of IPC reveal responses and JS editor state (security review item), live-webview ACL probe evidence, and non-macOS platform evidence. CLI black-box organization round-trip coverage exists in `tests/org_parity.rs` but does not yet exercise every note stdin-frame variant.
