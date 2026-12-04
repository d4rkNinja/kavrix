# Custom fields

**Feature IDs:** `KAV-CRED-006` (primary), `KAV-CRED-007`  
**Specification status:** target specification; inline custom fields implemented in the shared Rust service

## Purpose and user problem

Real credentials rarely fit a fixed schema: an API key may also need an organization ID, region, endpoint, or secondary token. Users must extend any credential with typed, policy-bearing custom fields without leaving the shared credential model.

## Existing implementation status

`CredentialService::add_field` / `update_field` / `remove_field` / `reorder_fields` persist custom fields as item-local `itemFields`/`itemValues` definitions — never as template fields. Custom fields are validated by the same `present_value_from_input` pipeline and `ValidationConstraints` as template fields. Removed custom fields are archived into `archivedFieldValues` rather than silently destroyed.

## Proposed improvements

- Expose field add/edit/remove/reorder uniformly in every interface over the same `CredentialService` field mutations, including masked-update semantics.
- Render field-type-aware editors from the closed `CredentialFieldType` enum instead of interface-local type lists.
- Keep reveal and clipboard release policy-driven per field via `credential_reveal_field`/`credential_copy_field` rather than bulk reveal.

## User journeys

- A user adds an `organization_id` text field and a `secondary_token` secret field to an existing API-key credential through `field add`, then reorders fields in the TUI details pane.
- A desktop user edits a field label and constraints through `CustomFieldBuilder`; masked values submit as keep/replace/clear without re-sending untouched secrets.
- A script copies a single field to the clipboard with `field get --copy`, which enforces the field's copy policy and auto-clears.

## Field types

`Text`, `Secret`, `Username`, `Password`, `ApiKey`, `Token`, `Url`, `ConnectionUri`, `Email`, `Number`, `Boolean`, `Date`, `MultilineText`, `Json`, `PrivateKey`, `PublicKey`, `Certificate`, `TotpSeed`, `RecoveryCodes`, `EnvironmentMap`. The enum in `src/modules/credential/domain.rs` is closed and authoritative; interfaces must not invent types.

## Business rules

- Every field carries a stable field ID, stable machine-readable key (`[a-z][a-z0-9._-]*`, 1–128 bytes, no adjacent/trailing separators), display label, type, origin (template/custom), required flag, sensitivity, cardinality, validation constraints, and copy/reveal/reauthentication/export policy metadata.
- Inherently sensitive types (`Password`, `ApiKey`, `Token`, `Secret`, `PrivateKey`, `TotpSeed`, `RecoveryCodes`, `ConnectionUri`, `EnvironmentMap`) are sensitive by default and cannot be downgraded through the legacy wire schema; non-sensitive types start non-sensitive unless explicitly marked sensitive.
- Keys are unique across the union of template and custom fields; `DuplicateFieldKey` rejects shadowing in either direction.
- `MaskedUpdate` distinguishes keep/replace/clear: an unchanged masked value round-trips untouched, `Clear` writes the explicit `empty` state (forbidden on required fields), and placeholder strings like `********` are never persisted.
- Template-owned fields cannot be removed or redefined; `remove_field` rejects them with a typed error and archives nothing.
- Required custom fields must carry a value at creation/add time.
- User-supplied executable validation (JavaScript, arbitrary regex) is forbidden; only the closed named validators and bounded min/max/scheme constraints are representable.

## Domain entities

`CustomFieldInput`, `CredentialField`, `FieldValueInput`, `FieldValueState`, `ValidationConstraints`, `FieldKey`, `FieldOrigin`, `CopyPolicy`, `RevealPolicy`, `ReauthenticationPolicy`, `ExportPolicy`.

## Request and response contracts

`docs/contracts/credential-fields.md` is authoritative: field mutation is a typed facet of `OP-CRED-007`; `credential_reveal_field` (`OP-CRED-005`) and `credential_copy_field` (`OP-CRED-006`) own explicit release. Field metadata responses are redacted by default via `FieldValueState` (`missing`/`empty`/`present{redacted,elementCount}`/`inapplicable`/`unreadable`).

## Validation rules and permissions

Bounds: ≤100 fields per credential, ≤1MiB per text value, ≤1000 recovery codes, ≤16 allowed schemes, min≤max on all constraint pairs. Reveal/copy evaluation runs before any decryption: `revealPolicy`/`copyPolicy` `never` hard-denies, `confirm` requires explicit confirmation, sensitive fields additionally enforce reveal policy.

## CLI, TUI, and desktop interactions

- **CLI** — `kavrix credential field add|list|get|edit|remove` plus the legacy `field *` structured adapters.
- **TUI** — add/edit/remove/reorder inside the details pane and create flow.
- **Desktop** — `CustomFieldBuilder` + `CredentialFieldRenderer` render from shared schema; IPC `credential_field_*` calls carry secrets only as `SecretString` transports.

## Service dependencies

All field mutations run inside `CredentialService`, which requires an unlocked vault and the datastore port; `credential_copy_field` additionally requires the composed `ClipboardPort` (absent adapters fail typed-unsupported). Interfaces hold no field business logic — CLI/TUI call the shared service directly and desktop reaches it through the credential IPC namespace.

## Edge cases and failure scenarios

Duplicate keys, missing required values, inverted bounds, unsupported named validators, sensitivity downgrade attempts, clearing required fields, removing template fields, reordering with an incomplete key set, stale revisions, and concurrent edits all fail closed.

## Compatibility considerations

Custom fields occupy `itemFields`/`itemValues` exactly as the legacy schema requires; `field.<fresh-uuid>` identities and archived values preserve referential integrity. See `docs/migration/credential-model-migration.md`.

## Acceptance criteria

- One shared field abstraction across templates and custom fields.
- Masked-update semantics preserve untouched values and never persist placeholders.
- Removal archives; template fields are protected from removal.
- No executable custom validation.

## Test scenarios

Per-type round trips, duplicate/shadowing rejection, masked keep/replace/clear, archived-field disjointness, reveal/copy policy enforcement, reorder completeness, and plaintext-canary scans.
