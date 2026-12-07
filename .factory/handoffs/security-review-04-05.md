# Independent security review — Feature 04/05 organization and secure notes

**Reviewed tree:** working tree at `623b4cd5b0f116a21a5013f7622f4beffb2abd94` (`main-rust`). The Feature 04/05 implementation commit is its parent `2daebf9`; the HEAD commit is a handoff/evidence documentation commit. Review was source-level and read-only. No implementation file was modified.

**Canonical roles followed:** `.factory/droids/security-agent.md` and `.factory/droids/review-agent.md`, with the `security-review` skill. Required reading included `AGENTS.md`, rule 00 and rules 04–08, the folder/tag/secure-note/interface/data feature specifications, organization/secure-note/desktop operation contracts, organization migration documentation, security invariants, threat model, trust boundaries, secret lifecycle/reveal, desktop/organization/credential security documents, and ADRs 0006–0008.

## Findings table

| ID | Severity | Finding | Primary evidence |
| --- | --- | --- | --- |
| F-01 | **High** | Desktop confirmation is renderer-self-asserted, so any compromised renderer code can authorize reveal/copy/destructive operations without a user gesture. | `desktop/capabilities/default.json:5-76`; `src/infrastructure/ipc/organization.rs:848-857,859-899`; `src/infrastructure/ipc/credential.rs:1477-1510`; `src/modules/note/mod.rs:398-404` |
| F-02 | **High** | Desktop edit of a sensitive note loads plaintext without the explicit risk confirmation enforced by the TUI and required by the feature contract. | `desktop/frontend/src/features/notes/screens/SecureNotesScreen.tsx:143-151`; `desktop/frontend/src/features/notes/components/AttachedNotes.tsx:146-154`; contrast `src/presentation/tui/app.rs:1000-1016` |
| F-03 | **High** | Desktop sensitivity downgrade silently self-confirms in the same save operation, bypassing the intended separate downgrade gate. | `desktop/frontend/src/features/notes/components/NoteEditorDialog.tsx:80-100`; engine expectation `src/modules/note/mod.rs:458-464`; contrast CLI `src/commands/support/organization_ops.rs:842-869` |
| F-04 | **High** | Desktop plaintext note drafts remain in React state after save/cancel/close; parent screen copies also remain until view/lock unmount. There is no close-time clearing. | `desktop/frontend/src/features/notes/components/NoteEditorDialog.tsx:39-62,104-115,168-170`; `SecureNotesScreen.tsx:55-60,143-151,280`; `AttachedNotes.tsx:55-60,228-243` |
| F-05 | **Medium** | IPC reveal responses intentionally cross in plaintext but are copied into ordinary non-zeroizable serde/response strings; field reveal response types additionally derive plaintext-bearing `Debug`. | `src/infrastructure/ipc/organization.rs:871-874`; `src/infrastructure/ipc/credential.rs:940-1008` |
| F-06 | **Medium** | Every operation decrypts and parses the full payload into ordinary, non-zeroizing strings/JSON values, with additional full-value clones; note content is cloned again for projection/update/migration. Plaintext heap remnants outlive the zeroizing envelopes. | `src/modules/credential/service.rs:805-838,1097-1168`; `src/modules/credential/legacy.rs:392-457`; `src/modules/note/mod.rs:392-404,431-450,516`; `src/modules/migration/mod.rs:1259-1268,1387-1422` |
| F-07 | **Medium** | TUI zeroization is real for editor/undo ownership but incomplete around rendering and paste: reveal lines and sanitized paste are copied into ordinary strings, and `String::replace_range` reallocation remnants are outside zeroizing control. | `src/presentation/tui/components/mod.rs:28-30`; `src/presentation/tui/screens/mod.rs:377-400`; `src/presentation/tui/app.rs:1828-1856`; `src/presentation/tui/note_editor.rs:354-385,423-448` |
| F-08 | **Medium** | Migration post-write verification failure is not rollback and leaves the vault mutated, while the mandatory backup has no implemented restore workflow. The error path does not make that residual state explicit. | `src/modules/migration/mod.rs:1734-1762`; backup creation is pre-write at `src/modules/credential/service.rs:841-928` |
| F-09 | **Low** | `folder_update` can also perform the move operation when transport flags are set, so the separate `folder_update`/`folder_move` capability boundary is not operationally meaningful. | `src/infrastructure/ipc/organization.rs:206-299`; `desktop/capabilities/default.json:53-56` |
| F-10 | **Low** | Unsupported template mutation commands remain registered and capability-enabled, increasing IPC attack surface despite returning typed unsupported. | `desktop/capabilities/default.json:47-49`; registration `src/infrastructure/ipc/tauri.rs:1136-1167` |
| F-11 | **Informational** | Organization/note mutations are consistent with credential mutations in that neither family currently emits dedicated audit/history events. Tombstone/archive metadata is the only durable evidence. This is consistent but not the audit behavior required by the target operation contract. | `src/modules/credential/service.rs:2014-2058`; `src/modules/note/mod.rs:550-578`; `docs/security/organization-security.md:52-59` |
| F-12 | **Informational** | Desktop reveal auto-clear only drops React references after 60 seconds; it cannot erase JS heap strings. This is disclosed in security documentation and is not by itself a new defect, but it must not be described as memory erasure. | `SecureNotesScreen.tsx:99-107`; `AttachedNotes.tsx:88-92`; `desktop/frontend/src/App.tsx:81-99` |

**Counts:** critical 0; high 4; medium 4; low 2; informational 2.

## Detailed analysis

### 1. IPC reveal plaintext lifetime and desktop Rust state

The note reveal path is narrow and service-gated: `note_reveal_content` resolves the note through `NoteService`, and `NoteService::reveal_content` rejects an unconfirmed sensitive note before projecting content (`src/modules/note/mod.rs:392-404`). Copy does not return plaintext to JavaScript; it passes the `SecretString` to `copy_secret_text_best_effort` (`src/modules/note/mod.rs:410-420`). Those controls are correct.

The reveal response itself is not zeroizable. In `src/infrastructure/ipc/organization.rs:871-874`, the returned `SecretString` is exposed and inserted into `serde_json::json!({"content": ...})`. That creates at least one ordinary `String` inside a `serde_json::Value`; Tauri then serializes the value into IPC transport bytes, and the webview creates further immutable JS strings. The Rust adapter does **not** retain plaintext in `DesktopOrganizationState`, and no broad event emission was found. However, neither the `Value` string nor the serialized transport buffer is zeroized.

The credential field reveal path has the same shape with more copies: `RevealedFieldValue::Secret`, `MultipleSecret`, `RecoveryCodes`, and secret environment-map entries are converted with `expose_secret().to_owned()` at `src/infrastructure/ipc/credential.rs:965-1008`. `RevealedFieldResponse` and its nested response types derive `Debug` while containing plaintext `String`/`Vec<String>` fields (`src/infrastructure/ipc/credential.rs:927-963`). I found no current logging/formatting of those response values, so this is not an observed log leak, but the type is one accidental debug print away from disclosure and violates the redacted-Debug hygiene rule.

Some plaintext copies are inherent to revealing data through serde/Tauri/JS. The finding is not that plaintext crosses the boundary — that is the explicit feature — but that the implementation adds ordinary owned copies before serialization, uses plaintext-bearing `Debug`, and has no zeroization story for the Rust-side serialized response. Documentation correctly discloses webview/IPC residual copies; it does not fully enumerate the `serde_json::Value`/response-copy layer.

### 2. Desktop authorization and renderer trust boundary

The desktop window capability grants every credential/organization command to the same `main` window (`desktop/capabilities/default.json:5-76`). The commands are at least explicitly enumerated, and no shell/filesystem/clipboard/network plugin permission is granted. Reveal/copy also have separate command permissions. That is better than a broad wildcard.

Nevertheless, all desktop confirmation authority is only a boolean supplied by the same renderer. `NoteRevealTransport.confirmed` is a request field (`src/infrastructure/ipc/organization.rs:848-857`) and is passed directly into reveal/copy (`src/infrastructure/ipc/organization.rs:871-899`). The same pattern exists for credential field reveal/copy (`src/infrastructure/ipc/credential.rs:1477-1552`). The engine correctly fails closed when the boolean is false, but it cannot distinguish a real user confirmation from renderer code setting `true`. Because the webview is explicitly a separate trust boundary, this is not independent Rust authorization of the user gesture. A renderer XSS, compromised dependency, or malicious injected devtools script can directly invoke `note_reveal_content`, `note_copy_content`, `credential_reveal_field`, destructive removals, or downgrade-bearing updates with confirmation bits set. CSP and trusted local assets reduce but do not eliminate this class of renderer compromise.

This is a systemic desktop design limitation. It does not mean the service should accept missing flags; it means renderer-side dialogs cannot be treated as strong authorization evidence. A native/Rust-mediated confirmation, trusted user-gesture binding, or platform reauthentication mechanism is needed if the desktop threat model treats renderer compromise as in scope.

### 3. Desktop React editor and viewer state

The honest-UI edit flow is worse than the systemic self-authorization issue. In `SecureNotesScreen.edit` (`lines 143-151`) and `AttachedNotes.openEditor` (`lines 146-154`), clicking Edit invokes `service.reveal(..., confirmed: true)` immediately. No confirmation dialog appears. The TUI implements the intended behavior: sensitive edit first opens a dialog explaining that plaintext will be loaded and visible (`src/presentation/tui/app.rs:1000-1016`). The desktop therefore lacks a gate another interface enforces and violates the secure-note feature requirement that editing sensitive content passes through explicit authorization before content loads.

The editor plaintext lifecycle is also defective:

- `NoteEditorDialog` stores plaintext in `content` React state (`line 40`).
- The initialization effect only populates state when `open` is true (`lines 51-62`); there is no effect clearing content when `open` becomes false.
- Save calls `onClose()` and `onSaved()` (`lines 104-105`) but never clears `content`.
- Cancel/overlay close paths (`lines 114,169`) merely close the dialog.
- The standalone screen stores a second plaintext copy in `editingContent` (`SecureNotesScreen.tsx:57`) and passes it at line 280; its `onClose` only calls `setEditorOpen(false)`, so the parent copy remains too.
- Attached notes replicate the same parent-copy pattern (`AttachedNotes.tsx:58,228-243`).

Consequently plaintext remains referable in the mounted React component tree after cancel, failed save, successful save, and dialog close, until the entire screen is unmounted by view switching/lock. Even then JavaScript provides no zeroization; unmount only drops references and eventual GC does not erase memory. React DevTools in a development/tracing context can inspect hook state. Browser storage was not implicated: I found no note-content writes to `localStorage`, `sessionStorage`, IndexedDB, cookies, analytics, or logs. The sidebar cookie is unrelated UI state. Error rendering uses backend/local error messages, not note content, in the reviewed paths.

Revealed viewer state has a deliberate 60-second timeout (`SecureNotesScreen.tsx:99-103`, `AttachedNotes.tsx:88-92`) and is cleared when selection changes or the attached viewer closes. That is correct as a display-timeout control, but it is reference dropping, not memory erasure. The editor lacks even that reference-dropping behavior.

The markdown preview is safe-by-construction React text rendering and does not use `dangerouslySetInnerHTML` (`MarkdownPreview.tsx:3-50`). Its line splitting/slicing necessarily creates more JS string copies of already revealed plaintext; those copies are inherent to a JS viewer but reinforce why unnecessary retention must be minimized.

### 4. Sensitivity downgrade authorization

The engine implements the correct rule: sensitive → standard requires `confirm_sensitivity_downgrade` (`src/modules/note/mod.rs:458-464`). CLI requires the operator to pass the distinct `--confirm-downgrade` flag (`src/commands/support/organization_ops.rs:842-869`).

The desktop editor silently computes `confirmSensitivityDowngrade` from the before/after checkbox states (`NoteEditorDialog.tsx:99`). There is no separate warning or confirmation explaining that future reveal/copy will no longer be confirmation-gated. Thus any save that unchecks “Sensitive content” carries proof-of-confirmation automatically. This hollows out the engine gate even though the engine itself remains correct. TUI editing currently cannot downgrade sensitivity through the note editor, so the bypass is desktop-specific in practice.

### 5. TUI editor zeroization chain

The positive implementation is substantial: `NoteTextEditor` stores the document in `Zeroizing<String>`, undo/redo fragments are `Zeroizing<String>`, undo memory is bounded to 100 entries/4 MiB, `Debug` is deliberately absent/redacted, paste input from crossterm is wrapped in `Zeroizing`, and the markdown preview zeroizes its sanitized whole-document copy. On successful save or explicit cancel the owning editor is dropped; on lock/quit process state drops before terminal restoration. Save creates one explicit zeroizing `SecretString` copy so the edit session can survive a failed save (`src/presentation/tui/app.rs:2478-2482`). I found no note content in status messages, editor titles, confirmation text, or dialogs; titles are classified metadata.

The chain is still incomplete:

- `handle_editor_paste` creates `sanitized` as an ordinary `String` (`src/presentation/tui/app.rs:1843`) and drops it without zeroization. This is avoidable independently of crossterm's original event allocation.
- Reveal rendering maps every line through `cell(line)` (`src/presentation/tui/screens/mod.rs:394`), and `cell` allocates an ordinary sanitized `String` (`src/presentation/tui/components/mod.rs:28-30`). Those per-line plaintext copies are not zeroized. Ratatui frame/terminal copies are inherent to display, but this extra application-copy layer is not.
- Editing uses `String::replace_range` (`src/presentation/tui/note_editor.rs:355,430`). If reallocation occurs, the old allocation is not zeroized before allocator reuse. Zeroizing the final `String` cannot erase prior capacity or allocator remnants. The same limitation applies to undo coalescing growth and ordinary heap behavior.
- Selection itself stores only byte ranges, which is correct; no extra selection copy was found.

This does not invalidate the implementation's real zeroization work, but “the editor is zeroizing” must be understood as best-effort ownership hygiene with known unzeroized rendering/paste/reallocation residuals. Terminal scrollback/frame buffers remain additional unavoidable disclosure surfaces after explicit display.

### 6. Authorization consistency across CLI/TUI/desktop

Verified consistent or stronger behavior:

- Sensitive note reveal: CLI requires `--confirm` or interactive confirmation before calling reveal (`organization_ops.rs:788-793`); TUI opens a risk dialog for sensitive notes (`app.rs:1029-1046`); desktop reveal/copy buttons use explicit confirmation dialogs (`SecureNotesScreen.tsx:299-316`, `AttachedNotes.tsx:303-320`). Service enforcement is common.
- Note copy: TUI and desktop confirm every copy, including standard notes; CLI confirms sensitive copies and auto-authorizes standard copies (`organization_ops.rs:915-920`). TUI/desktop are stricter, not weaker. The engine-level rule remains sensitivity-based.
- Note removal: all three interfaces pass through explicit confirmation and the engine independently requires `confirmed` (`src/modules/note/mod.rs:550-559`).
- Recursive folder removal: CLI confirms (`organization_ops.rs:365-376`), TUI uses a strategy picker followed by a destructive confirmation (`app.rs:2302-2322`), desktop requires the explicit removal dialog/strategy choice (`OrganizationSidebar.tsx:215-225,524-537`). The engine independently requires confirmation for recursive removal.
- In-use tag removal: CLI, TUI, and desktop all expose confirmations, and the engine enforces confirmation when usage exists. Desktop shows usage counts in the dialog (`TagManagerDialog.tsx:243-267`); TUI does likewise (`app.rs:2351-2368`).

Inconsistent/missing gates:

- Desktop sensitive note edit lacks the TUI-style explicit risk confirmation (F-02).
- Desktop sensitivity downgrade auto-populates the engine confirmation bit (F-03).
- All desktop confirmations are renderer-self-asserted rather than independently mediated in Rust (F-01).

### 7. Tauri capability granularity and exposed commands

Positive controls: every command is explicitly registered; there is no generic executor, shell plugin, filesystem plugin, clipboard plugin, remote network permission, or unrestricted event emission permission. Capabilities are per command, including separate reveal/copy permissions. CSP in `desktop/tauri.conf.json` is restrictive (`default-src 'self'`, no object-src, no frame ancestors, no form action), and `withGlobalTauri` is false.

Granularity defects remain:

- `folder_update` accepts `parent`, `root`, and `moveParent` and calls `move_folder` (`src/infrastructure/ipc/organization.rs:206-299`). Therefore the `folder_update` command is not limited to update semantics even though `folder_move` is a separate capability. Because the current single window receives both permissions this is not a present privilege escalation inside the shipped capability set, but it makes future least-privilege separation unreliable.
- `template_create`, `template_update`, and `template_remove` are registered and capability-enabled even though they intentionally return typed unsupported. They should not be exposed until implemented; unsupported commands are preferable to fake success but are still unnecessary attack surface.
- Event listen/unlisten are broad core capabilities. Current code does not emit secret-bearing events, and unscoped emission is not granted, so this is acceptable today but must not become a future broad secret-event channel.

### 8. Migration security

The migration planner/reporting implementation is largely careful. Per-note plans retain title/metadata and `content_bytes` but not content (`src/modules/migration/mod.rs:148-170`). Preview/apply JSON emits titles, ids, ownership, tags, counts, and byte lengths, with control sanitization, and no content field (`src/commands/migrate/mod.rs:152-173,203-281`). Conflict messages use ids/indexes and classifications rather than content. Verification failure strings are count/boolean matrices (`src/modules/migration/mod.rs:1667-1678`), not plaintext. I found no logging framework or note-content error interpolation in the migration path.

The backup path is strong in the reviewed file-store implementation:

- backup JSON contains the encrypted database/vault records (`encryptedCatalog`, `wrappedVaultRoot`, `encryptedPayload`) rather than decrypted payload JSON (`src/modules/credential/service.rs:856-868`; document serializers confirm ciphertext fields at `src/modules/database/documents.rs:184-199,316-330`);
- destination must be vacant and safe (`service.rs:870-883`);
- the filesystem helper creates the temporary file owner-only (`0600` on Unix), writes/syncs it, publishes create-only by hard-link, syncs the directory, and validates the exact published object (`src/infrastructure/filesystem/mod.rs:251-285,305-394`);
- the service reads the artifact back bounded, byte-compares it, reparses/compares both encrypted document models, and removes it best-effort on verification failure (`service.rs:884-918`).

The migration mutation itself is one `CredentialService::mutate` transaction and completion assertions compare copied note content before publication (`src/modules/migration/mod.rs:1467-1504`). That is correct atomic publication behavior.

The recovery posture is still weak: post-write verification occurs only after the mutation (`src/modules/migration/mod.rs:1754-1762`). If it fails, the mutation is already published. The mandatory backup is not restorable by any shipped command, and the error does not explicitly say whether the vault remained migrated or what the operator can do. Because in-transaction validation/assertions make post-write verification failure unlikely, this is medium rather than critical, but it is not a rollback-safe migration workflow.

Migration also amplifies plaintext lifetime: the source legacy note already exists in the decrypted payload, `embedded_note_content` copies it into an ordinary `String` (`lines 1259-1268`), and the copy is inserted into `secure_notes` (`lines 1387-1422`). That duplication is semantically necessary because original embedded notes are preserved, but it is not zeroizing memory hygiene.

### 9. Audit behavior and encrypted-at-rest claims

Audit/history consistency is neutral: I found no dedicated audit event emission for credential mutations, folder/tag mutations, note mutations, or migration. Credential removal preserves encrypted history/opaque records and tombstones the item (`src/modules/credential/service.rs:2014-2058`); note removal/folder recursive removal use archival/tombstone metadata. Thus organization mutations are not missing relative to an existing credential-audit implementation — the unified audit surface simply does not exist yet. This is consistent but remains a verification blocker for the target operation contract.

The encrypted-at-rest claim is supported by the reviewed persistence model. Folder definitions, tag definitions, secure-note records, item folder/tag associations, and the migration marker are fields of `StructuredVaultPayload` (`src/modules/credential/legacy.rs:392-416`). Mutations canonicalize that payload and pass it to `vault_seal` before compare-and-write publication (`src/modules/credential/service.rs:1126-1145`; sealing at `1024-1095`). I found no plaintext organization index, sidecar table, storage-level folder/tag/note column, browser persistence, config-file cache, or plaintext note cache in the reviewed source. Metadata exists plaintext only in memory after unlock and in authorized interface responses. MongoDB/file stores receive encrypted records through the storage boundary; no organization-specific plaintext persistence path was found.

## Verified-correct controls

1. Sensitive note reveal/copy is service-gated before content projection; unconfirmed sensitive notes fail `ConfirmationRequired` (`src/modules/note/mod.rs:398-404`). Copy does not return plaintext to callers or JavaScript (`src/modules/note/mod.rs:410-420`).
2. Note metadata projections omit content, content length, and digests (`src/modules/note/mod.rs:161-190`); list/detail IPC responses are metadata-only (`src/infrastructure/ipc/organization.rs:78-84`).
3. Credential-attached note inheritance is enforced both at creation and update in the service (`src/modules/note/mod.rs:231-235,468-498`), with schema validation also rejecting folder/tag data on attached notes.
4. Note creation input is not accepted through CLI argv; CLI uses bounded stdin frames/base64 frames (`src/commands/support/organization_ops.rs:674-701`). Desktop request content deserializes into `SecretString` (`src/infrastructure/ipc/organization.rs:624-639,769-790`).
5. Request DTOs use `deny_unknown_fields` and explicit transport bounds across the reviewed organization/credential IPC adapters.
6. Tauri command registration is explicit; no generic shell/REST/IPC executor was found. Clipboard copying stays inside Rust rather than using a JavaScript clipboard permission.
7. Desktop markdown rendering is inert React text and does not use `dangerouslySetInnerHTML`; TUI markdown preview is a local styled-text renderer with no HTML/network/resource loading.
8. TUI sensitive edit and reveal have explicit risk-context confirmations; destructive note/folder/tag operations have confirmation paths. Palette and key paths dispatch the same actions.
9. TUI editor ownership uses zeroizing document and undo/redo fragment types, bounded undo memory, redacted/manual debug behavior, discard protection, and drop-on-cancel/save ownership transfer.
10. Folder hierarchy, tag normalization, revision, transaction, and payload validation remain in shared services; I did not find interface-side reimplementation of those business rules.
11. Recursive folder removal tombstones/archives rather than plaintext-hard-deleting credentials or notes.
12. Migration reports are secret-free with respect to note/credential content; no content field or content-bearing error string was found in preview/apply output.
13. Migration backup creation is create-only, owner-only on Unix, readback-verified, byte-compared, and model-compared before mutation; publication uses the protected atomic-create filesystem path.
14. Migration apply is one service mutation with in-transaction completion assertions and fail-closed blocking conflicts.
15. Organization data is encrypted at rest inside the vault payload; no plaintext metadata index or frontend persistent cache was identified.

## Recommended remediations in priority order

1. **Add real desktop sensitive-edit mediation.** Before loading existing sensitive content into either editor, show the same explicit risk confirmation used for reveal. Do not reuse a previously revealed value for edit without either a fresh confirmation or an explicitly approved timeout/reauthorization policy.
2. **Replace boolean-only desktop confirmation for security-critical release boundaries.** Use a Rust/native confirmation step, platform reauthentication, or another design that renderer script cannot mint. At minimum document that current `confirmed` is only renderer-attested and cannot resist renderer compromise.
3. **Require a distinct downgrade confirmation on desktop.** Do not auto-populate `confirmSensitivityDowngrade` from the checkbox diff; present risk text and require a separate explicit approval.
4. **Clear desktop editor plaintext references on every close path.** Clear child `content`, parent `editingContent`, editing note state, and any preview state on save/cancel/dismiss/lock/view change. Consider unmounting the editor component rather than keeping it mounted closed. Document that JS clearing is reference-dropping, not memory erasure.
5. **Minimize IPC response copies and remove plaintext-bearing `Debug`.** Avoid `serde_json::Value` for reveal responses where typed serialization can reduce copies; remove or redact `Debug` on plaintext response types; investigate whether Tauri serialization buffers can be zeroized or wrapped before crossing.
6. **Reduce decrypted-payload copy amplification.** Eliminate the `Value` clone in `parse_structured_payload`, avoid unnecessary note clones in update paths, and track remaining architectural full-payload exposure as an explicit accepted residual with a memory-hardness plan.
7. **Close TUI avoidable-copy gaps.** Zeroize sanitized paste buffers, avoid per-line ordinary copies in reveal rendering where borrowed sanitized fragments can be used, and document `replace_range`/terminal-frame residuals precisely.
8. **Make migration failure/rollback semantics operator-explicit.** Implement restore before claiming operator-safe rollback; until then make verification errors state clearly whether the mutation was published and what recovery is impossible. Prefer pre-commit verification sufficient to make post-commit verification a consistency check rather than a safety dependency.
9. **Split folder update/move IPC semantics.** Remove move behavior from `folder_update` or model it as one explicitly documented operation/capability; do not expose two permissions for a confused command boundary.
10. **Unregister unsupported template mutation commands/capabilities** until they are implemented.
11. **Implement the unified audit surface before marking this feature family verified.** Record redacted metadata events consistently for credential, folder, tag, note, and migration mutations; until then keep the status unverified.
12. **Add adversarial regression tests.** Cover desktop edit/downgrade confirmation absence/presence, editor-close plaintext reference clearing, note reveal canary absence from metadata/errors/migration reports/backup plaintext JSON, folder-update capability confusion, and TUI paste/render zeroization-oriented ownership where feasible.

## Review limitations and handoff metadata

- This was a static adversarial source review. Per the read-only instruction I did not run tests/builds or mutate `target/`; no new runtime evidence is claimed. Existing tests/documentation were treated as claims, not proof.
- Files changed: only this new handoff file. Implementation files changed: none.
- Feature IDs: `KAV-CRED-008`, `KAV-CRED-009`, `KAV-CRED-010`, `KAV-DATA-008`, plus interface-parity surface `KAV-UI-*`.
- Commands run: read-only `git` inspection, `find`, `grep`/`rg`-style source searches, and file reads. No verification gates were run.
- The review did not attempt live webview exploitation, React DevTools inspection, memory scanning, platform clipboard testing, MongoDB migration testing, or native Windows/macOS ACL validation. Those remain required evidence areas.
- Unresolved security decision: whether renderer-attested confirmation is acceptable for the desktop development preview, or whether native/Rust-mediated user confirmation is a release blocker. My recommendation is that it should be a release blocker for secret-bearing desktop operations.
