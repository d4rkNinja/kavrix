# Organization and secure-note security posture

**Feature IDs:** `KAV-CRED-008`, `KAV-CRED-009`, `KAV-CRED-010`  
**Status:** as-built security documentation for the implemented subset; independent security review is not complete — see the open review items at the end.

## Organizational-only boundary

Folders and tags are organizational labels, never security containers. This is a load-bearing invariant:

- Authorization identity remains the stable credential/field id; moving a credential between folders, tagging it, or merging/removing tags changes only `folder_id`/`tag_ids` inside the encrypted payload.
- No policy, grant, execution reference, or reveal/copy decision evaluates folder or tag membership. Introducing folder- or tag-scoped authorization is a security-critical change that requires an explicit approved decision, not an enhancement.
- Vaults remain the encryption and access boundary. Cross-vault organization references are structurally impossible: references resolve only inside the single authenticated vault payload, and every record carries the vault id validated against it.

## Encryption at rest

All organization data (folder/tag/note records, item `folderId`/`tagIds` associations, the migration marker) lives inside the encrypted structured vault payload sealed under the per-vault root key. There are no plaintext indexes, no storage-level organization columns, no browser/webview persistence of organization data, and no caching layer outside the encrypted payload. MongoDB and file stores remain zero-knowledge: adapters are structurally unable to decrypt or inspect organization records. Payload integrity (AEAD plus canonical revalidation on every operation) covers organization records exactly like credential fields.

## Sensitive note handling

- Note content is plaintext only inside the decrypted in-memory payload. List/metadata/error/audit-shaped outputs never carry content; `Debug` on note wire records and requests is redacted.
- Sensitivity defaults to `sensitive` on every interface; the classification is data, not a guarantee — it gates exactly one thing: the explicit confirmation requirement on reveal/copy and the downgrade confirmation.
- Reveal/copy authorization precedes content projection on every call (`ConfirmationRequired` fail-closed); there is no bulk-export or list surface that includes content.
- Copy routes through `CredentialService::copy_secret_text_best_effort` — the composed `ClipboardPort` contract — so plaintext never returns to the caller, never crosses the JavaScript boundary, and fails typed-unsupported on headless platforms rather than falling back to display.
- CLI `note show --reveal` emits plaintext to stdout (or into the JSON document) only after the confirmation gate; this is the operator's explicit terminal-exposure decision, consistent with the field reveal contract, and the same residual-exposure caveats apply.
- Markdown content is inert data in every interface: no HTML rendering, no script execution, no external resource loading. The desktop preview is safe-by-construction React rendering without `dangerouslySetInnerHTML`; terminal interfaces render control-sanitized text.

## Authorization requirements per operation

| Operation class | Gate |
| --- | --- |
| folder/tag/note create, update, move, assign, merge, pin | invocation-scoped vault unlock only |
| folder remove `recursive` | unlock + explicit confirmation (archives credentials/notes at scale) |
| tag remove in-use | unlock + explicit confirmation (rewrites associations at scale) |
| note reveal/copy sensitive content | unlock + explicit confirmation per call |
| note sensitivity downgrade | unlock + explicit downgrade confirmation |
| note remove | unlock + explicit confirmation |
| credential moves (bulk) | unlock; optional per-credential expected revisions |
| migration apply | unlock + verified backup + explicit confirmation (see `docs/migration/organization-migration.md`) |

No operation in this family currently evaluates policies or grants — the policy/grant evaluator itself remains scaffolded (`KAV-POLICY-*`/`KAV-GRANT-*`), so there is no additional authority layer to enforce. When it lands, organization operations must not silently bypass it; this is recorded as a security integration dependency.

## Plaintext lifetime notes

Documented residual copies for note content and organization metadata: the decrypted payload exists in process memory for the duration of each operation (read-modify-write cycle); editor buffers in the TUI are zeroizing types dropped with the editor state; CLI reveal output persists in terminal scrollback; clipboard content is best-effort auto-clear only. Desktop reveal responses cross the IPC boundary as serialized JSON strings — Tauri serialization, the webview JS heap, and React component state create copies the engine cannot zeroize. This residual set is inherent to the current reveal-transport design; it is disclosed here rather than claimed away.

## Cross-vault and concurrency protections

- `assert_vault_scope` binds every operation to the unlocked vault; the vault root key is constant-time re-verified against freshly authenticated storage before any payload use.
- Recursive folder removal tombstones credentials rather than deleting them, exactly matching credential-removal semantics — organization cleanup cannot destroy secret material or its recoverability properties.
- Migration application is atomic in one compare-and-write mutation with post-mutation verification; the backup artifact is create-only owner-only and verified by readback before mutation begins.

## Open security review items (not yet verified)

Recorded honestly from the feature handoff; none of these is closed:

1. Plaintext lifetime in IPC reveal responses and desktop JS editor/viewer state (copies in the webview layer are unmeasured).
2. Tauri command capability granularity for organization commands (per-command permissions exist; whether reveal/copy need separate narrower capabilities is undecided).
3. Audit behavior for organization mutations — currently no dedicated audit events; audit surface scaffolded.
4. Legacy embedded-note handling during/after migration (opaque preservation is deliberate, but user visibility is absent).
5. Whether attached-note inheritance is consistently enforced on every interface path (engine-enforced; interface regression coverage thin).
6. Clipboard behavior parity for note copy across platforms (no real OS-clipboard evidence; recording-fake coverage only).
