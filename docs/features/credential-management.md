# Credential management

**Feature IDs:** `KAV-CRED-001` through `KAV-CRED-014`  
**Specification status:** target specification with legacy compatibility evidence

## Purpose and user problem

Users need one clear credential model for simple secrets and rich multi-field credentials without learning Context/Service/Item internals. They must be able to create, find, organize, update, reveal selectively, rotate, restore, and safely remove credentials while authorization remains bound to stable identities.

## Existing implementation status

Legacy 0.3.4 ships flat v2 credentials and structured context/service/item records with typed fields, notes, tags schema support, expiry/rotation metadata, bounded snapshots, and canonical references. It does not provide the simplified user-facing credential/folder model.

Rust: `CredentialService` (`src/modules/credential/`) implements the credential workflow end to end — create/list/show/reveal/copy/update/rename/duplicate/remove, field add/list/get/edit/remove/reorder, the 16-template built-in registry with draft validation, masked-update semantics, reveal/copy policy enforcement, and structured `context/service/item` reference resolution. All three interfaces are wired: CLI leaf adapters (`src/commands/support/credential_ops.rs`, including legacy `item`/`field`/`context`/`service`-flag compatibility), a Ratatui TUI (`src/presentation/tui/`, `kavrix tui`), and the desktop credentials workspace (`credential_*` IPC + `desktop/frontend/src/features/credentials/`). Organization features that were deferred here are now implemented in their own services and documented separately: optional folders (`KAV-CRED-008`, [folder-management.md](folder-management.md)), managed tags (`KAV-CRED-009`, [tag-management.md](tag-management.md)), and secure notes (`KAV-CRED-010`, [secure-notes.md](secure-notes.md)). Deferred within this family: history/restore (`KAV-CRED-012`), `context *`/`service *` management routes, `stats`, and user-defined template persistence (typed `TEMPLATE_UNSUPPORTED`). Verification is macOS-engine integration plus full gate sweep only; see the feature catalog for evidence scope.

## Proposed improvements

- Credential is the primary concept; folder is optional.
- Unified templates share one aggregate, field model, persistence path, and service.
- Stable credential/field identities back authorization bindings.
- Guided templates for Secret, API Key, Access Token, Login, Database, Connection String, Environment Variables, Cloud Credentials, SSH Key, Certificate, TOTP Secret, Recovery Codes, JSON Credential, Secure Note, and Custom Credential.
- Cloud/SSH/template workflow breadth that is not shipped in legacy is classified as enhancement.

## User journeys

1. Beginner creates `openai` without creating folders.
2. Advanced user creates a Database credential with host, port, username, password, database, notes, tags, expiry, and rotation metadata.
3. User renames/moves it; policies and grants remain bound to stable IDs.
4. User restores a prior authenticated snapshot as a fresh revision.
5. User permanently removes a credential only after explicit conflict/authorization checks.

## Business rules

- Display names are labels; names may be non-unique unless vault policy imposes uniqueness. Resolution by name must fail closed on ambiguity in security-sensitive operations.
- Folders are optional organizational labels, not security containers.
- Tags cross-cut folders without copying credentials.
- Sensitive fields are masked by default and require explicit reveal/copy authorization.
- Notes are encrypted; pinning is presentation metadata, not plaintext exposure.
- History retention is bounded (legacy structured behavior: 100 snapshots/item and 10,000/vault) and restoration creates a fresh revision.
- Deletes archive where legacy semantics require; permanent removal is explicit and protected.
- Duplicate/overwrite behavior is explicit; no silent replacement.

## Domain entities

`Credential`, `CredentialId`, `CredentialRevision`, `CredentialTemplate`, `Field`, `FieldId`, `FieldType`, `FolderPath`, `Tag`, `EncryptedNote`, `ExpirationMetadata`, `RotationMetadata`, `CredentialSnapshot`, `CredentialSummary`, and compatibility projections for legacy flat names/context/service/item paths.

## Request and response contracts

Operations include create, get/show, list/search, edit, rename, move, archive/remove, restore revision, generate-into-credential, duplicate-check, and template inspection. Requests carry vault/profile/session context, typed IDs or explicit name-resolution mode, expected revision for mutation, field values as secret containers, and overwrite/conflict policy. Responses are redacted summaries by default; sensitive material is returned only through explicit authorized operations.

## Validation rules

- Bound names, folder depth/counts, tag counts/lengths, field counts/types, note sizes, metadata dates, template schemas, snapshots, and input JSON.
- Reject malformed IDs, ambiguous paths, invalid revisions, conflicting duplicate handling, unsupported template version, and plaintext arguments.
- Validate control characters and canonical serialization before persistence.

## Permissions and security requirements

- Authorization precedes decryption/reveal/injection.
- Renaming/moving must never broaden or bypass restrictions.
- Field-level reveal policy can be stricter than credential-level policy.
- Audit records access/reveal outcomes without plaintext.
- Migration mappings must never silently rebind a policy or grant to a different credential/field.

## CLI, TUI, and desktop interactions

- **CLI** — CLI: preserve legacy flat/structured compatibility routes and expose simplified credential operations as adapters over the same operations; stdin/JSON/exit contracts remain CLI-specific.
- **TUI** — TUI: provide searchable credential list, template-guided forms, folder/tag editing, masked fields, explicit reveal/copy confirmation, history view, and restore confirmation with control-sanitized rendering.
- **Desktop** — Desktop: provide the same credential workflows through typed IPC, guided templates, accessible forms, explicit destructive/reveal dialogs, and no plaintext persistence in frontend state. The vault unlock screen (`UnlockScreen`) mirrors the real auth lifecycle: the dot-matrix lock mark pulses while Rust verifies, shows success only after the engine returns `locked === false` with profile, database, and vault ids present (a resolved-but-still-locked response is an error, never a success animation), and dims after a failed attempt; inputs, recovery, and start-over routes are disabled while an attempt is in flight, and secret fields clear before the success beat hands off to the workspace. The background is an encrypted matrix field (Canvas 2D dot grid with slow waves, faint groups, a radial lift at the lock, scan pulses, and pointer/press ripples; ~30fps, paused while hidden, static under reduced/off motion) that reads only pointer coordinates. The pre-auth footer carries only safe facts (locked state, local/remote storage, app version, “Encrypted locally”) — vault names exist only in the encrypted catalog and appear post-unlock, and no algorithm is named because the engine does not expose one pre-auth. The engine has no attempt counter or lockout; the failure count only swaps helper copy. Locking leaves the unlocked shell immediately and the Lock button stays disabled until the engine confirms. The All Credentials workspace separates location (App-owned organization selection), selected credential, associated folder highlight, and tag filters: selecting a credential never changes the location filter; folder breadcrumbs and clicking "Vault root" navigate by stable id; tag chips filter by managed tag id; the list shows folder path, colored managed-tag chips, and expiry lifecycle with comfortable/compact densities; the split is resizable at lg+ with a persisted width preference (`kavrix.credentials-workspace.v1`, presentation-only, never credential data). Field stable keys and revision numbers are shown only under the detail pane's Advanced disclosure. Creation requests from folder context menus are consumed exactly once. Credential history/inspect and restore (`KAV-CRED-012`) remain deferred — there is no credential-history IPC route, so the workspace offers recorded Usage instead and never fakes a history view.
## Service dependencies

Vault resolution, storage transactions, encryption/key hierarchy, authorization evaluator, audit writer, template/schema validation, canonical serialization, migration mapping, and conflict/expected-revision handling.

## Edge cases and failure scenarios

Ambiguous names, duplicate names, slash-containing legacy flat names, missing fields, malformed templates, deleted credentials referenced by policies/grants, revision conflicts, corrupt ciphertext, history cap enforcement, externally modified vaults, incompatible structured payload versions, and cancellation after decrypt-before-write.

## Compatibility considerations

Preserve byte/read compatibility for pinned legacy artifacts unless this specification or an ADR explicitly declares a migration. Record intentional deviations in `docs/migration/feature-parity.md` and, for commands, `docs/migration/command-compatibility.md`.

## Acceptance criteria

- Shared service implementation is the single business owner for the feature.
- Positive, negative, tamper, conflict, cancellation, and redaction behavior are tested at the appropriate boundary.
- CLI/TUI/desktop adapters, when present, invoke the same typed application operation and cannot bypass validation or authorization.
- Documentation, feature status, traceability, migration notes, and validation evidence are updated in the same change.

## Test scenarios

Tests use synthetic credentials, temporary storage, disposable infrastructure, and isolated homes. Required scenarios are selected from domain, service, crypto vector, storage integration, authorization regression, concurrency, migration, backup/recovery, CLI contract, Tauri IPC, React contract, TUI interaction, native platform, and performance categories according to the feature.
