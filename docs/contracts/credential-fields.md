# Credential field contracts

**Feature IDs:** `KAV-CRED-004`, `KAV-CRED-005`, `KAV-CRED-006`, `KAV-CRED-007`, and `KAV-CRED-014`  
**Operation IDs:** field mutation is a typed facet of `OP-CRED-007`; explicit release operations are `OP-CRED-005` and `OP-CRED-006`; generated writes use `OP-CRED-018`  
**Status:** target application contract plus an implemented subset. The shared Rust credential service now implements custom-field add/update/remove/reorder, masked field-value updates, field list/get, and reveal/copy over the two storage classes, with CLI `credential field` routes, TUI field workflows, and desktop `credential_field_*` IPC. Legacy 0.3.4 has schema and command evidence for typed structured fields. Evidence is macOS-only unit/integration/jsdom subsets and the full gate sweep is pending rerun; this document is not release or cross-platform verification evidence. Sections below remain the target contract; implemented bound deltas are recorded in [credentials.md](credentials.md).

## Ownership and storage split

The shared credential service owns all field validation, placement, mutation, masking, reveal/copy orchestration, and revision behavior. Interface adapters may collect input and render redacted results but must not decide sensitivity, authorization, type validity, field placement, or conflict behavior.

There are exactly two active field storage classes in the legacy structured item payload:

| Class | Definition location | Value location | Owner |
| --- | --- | --- | --- |
| Template field | internal legacy group's `template.fields` | item `templateValues` | built-in template registry projection |
| Custom field | item `itemFields` | item `itemValues` | individual credential |

This split is mandatory. A custom field must not be written into `templateValues`, and a template-owned value must not be rewritten as an item-only custom value. Custom field IDs and stable keys must be unique within the credential and cannot shadow template field IDs or stable keys. Archived field definitions/values use `archivedFieldValues` and are not active fields.

The default legacy flat compatibility field is a sensitive custom/item field with stable key `value` in the legacy default projection. That compatibility fact does not make every simplified Secret template implementation custom-field-based; built-in template fields follow the template placement rule above.

## Core conceptual types

```text
FieldSelector = one of {
  fieldId: FieldId                    # preferred stable identity
  stableKey: StableFieldKey           # exact key within one credential
  legacyFieldReference: exact legacy canonical field reference
}

FieldDefinitionInput {
  fieldId: FieldId?                   # existing custom field only; generated for new fields
  stableKey: StableFieldKey?          # immutable after creation
  label: non-empty bounded label
  description: bounded non-secret text?
  type: FieldType
  required: boolean
  sensitive: boolean
  repeatable: boolean
  copyable: boolean
  searchableLocally: boolean
  showInPreview: boolean
  validationRules: ClosedValidationRules?
  selectOptions: SelectOption[]?
  environmentVariableName: bounded shell-independent name?
  copyPolicy: "never" | "allowed" | "confirm"
  revealPolicy: "never" | "timed" | "confirm"
  reauthenticationPolicy: "never" | "after-lock" | "always"
  exportPolicy: "never" | "encrypted-only" | "guarded"
}

CustomFieldInput {
  definition: FieldDefinitionInput
  value: FieldValueInput?
}

FieldValueAssignment {
  field: FieldSelector
  value: FieldValueInput
}

FieldValueInput = one of {
  missing {}
  empty {}
  inapplicable { reason: bounded non-secret text? }
  present { content: FieldValueContentInput }
}

FieldValueContentInput =
  single FieldScalarInput
  | multiple ordered bounded list of FieldValueElementInput

FieldScalarInput = one of {
  text { value: non-secret text input }
  secret { value: zeroizing secret input }
  number { value: finite number }
  boolean { value: boolean }
  itemReference { credentialId }
  attachmentReference { attachmentId }
  environmentEntry { key, value classification text-or-secret }
}
```

`unreadable` and `orphaned` are output/persistence states, not accepted user input. `orphaned` appears only inside archived field values. `missing`, `empty`, and `inapplicable` are distinct explicit states; they are not interchangeable with empty strings. Present text and secret scalars cannot be empty under the legacy present-value invariant.

For new custom fields, callers may supply a stable key. If they do not, the service may derive one from a label only when the label already satisfies the stable-key grammar; otherwise it must generate a collision-checked opaque key. Once written, stable keys and field IDs are immutable even when labels change.

## Closed field types

The target compatibility type enum is closed:

```text
text, secret, password, username, email, url, phone, number, boolean,
date, datetime, multiline, secure-multiline, api-key, access-token,
refresh-token, client-id, client-secret, connection-string, host, port,
database-name, private-key, public-key, certificate, totp-secret,
recovery-code-list, json, select, multi-select, tags, environment-map,
command-snippet, attachment, item-reference, custom
```

The implemented `CredentialFieldType` in `src/modules/credential/domain.rs` currently accepts 20 type variants covering the common secret/material classes. Persisted payloads containing a wire type outside that subset fail closed as malformed during structured-payload validation rather than being silently reinterpreted; widening the accepted subset is an explicit schema decision, not an adapter choice.

The following types are inherently sensitive in the legacy schema and must always have `sensitive: true`:

```text
secret, password, api-key, access-token, refresh-token, client-secret,
connection-string, private-key, totp-secret, recovery-code-list,
secure-multiline
```

Other field types may be marked sensitive when the product contract permits, but sensitive classification cannot be weakened merely because a value looks harmless. Field type presence does not imply a higher-level workflow: storing a TOTP seed is not code generation, storing SSH material is not SSH execution, and attachment/item-reference schema support is not lifecycle support.

## Redacted output types

```text
RedactedFieldSummary {
  fieldId: FieldId
  stableKey: StableFieldKey
  label: control-safe label
  type: FieldType
  storageClass: "template" | "custom"
  sensitive: boolean
  required: boolean
  repeatable: boolean
  valueState: "missing" | "empty" | "present" | "inapplicable" | "unreadable"
  redacted: true
  showInPreview: boolean
  updatedAt: Timestamp?
}

RedactedFieldDetail = RedactedFieldSummary plus {
  copyPolicy
  revealPolicy
  reauthenticationPolicy
  exportPolicy
  validationRules: ClosedValidationRules?
  nonSensitiveValue: optional non-secret rendered value only when definition permits
  warnings: SafeWarning[]
}
```

Sensitive plaintext is never present in list, search, show, template validation, duplicate-check, history-list, snapshot-list, error, progress, audit, or log output. Redaction uses the product's stable redaction rendering where compatibility requires it; output does not expose ciphertext, keys, or plaintext length by default. Non-sensitive values may be rendered only when the field definition and interface contract permit that exposure.

## Mutation contract inside `credential_edit`

Custom field mutation is a typed mutation facet of `credential_edit`; it is not a separate business service.

```text
CredentialFieldMutation = one of {
  upsertCustomField { definition: FieldDefinitionInput, value: FieldValueInput? }
  setFieldValue { field: FieldSelector, value: FieldValueInput }
  archiveCustomField { field: FieldSelector }
}
```

Rules:

1. `upsertCustomField` creates or updates only item-only definitions/values. It cannot create a template field, move a value between storage classes, or shadow a template field.
2. `setFieldValue` may target either a template or custom field, but writes only to the owning storage array. It never changes the definition type or sensitivity.
3. Field type and sensitivity are immutable in place. A change requires explicit archive plus recreation under a new field identity/key. Template type changes are blocked until a separately approved template-migration contract exists.
4. `archiveCustomField` removes the active definition/value from `itemFields`/`itemValues` and appends an archived orphaned definition/value with reason `user-archived`. It is not plaintext erasure and does not rewrite snapshots/history.
5. Template fields cannot be removed from one credential. `template-field-removed` archival is reserved for a future approved template migration and is currently blocked.
6. The default legacy flat `value` compatibility field is protected in the default compatibility projection and cannot be removed through a path that would break flat compatibility.
7. A mutation request is atomic at the parent credential boundary and requires the parent `expectedCredentialRevision` described in [credentials.md](credentials.md). Fields do not have independent authoritative revisions; `updatedAt` is metadata, not concurrency control.

## Validation invariants

The target contract preserves the legacy structured schema ceilings unless a migration explicitly versions them.

### Definition invariants

1. Stable keys are 1–128 characters matching `^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$`.
2. Field IDs are opaque legacy identifiers: 1–128 characters, ASCII alphanumeric first, then ASCII alphanumeric/`.`/`_`/`~`/`-`.
3. Labels are trimmed, non-empty, bounded to the legacy 256 UTF-16 code-unit ceiling, and control-safe for new simplified writes. Descriptions are bounded to 1,024 UTF-16 code units.
4. A definition's `copyable` boolean must agree with `copyPolicy !== "never"`.
5. Sensitive fields cannot define default values or appear in list previews. Sensitive fields must use `reauthenticationPolicy: "after-lock"` or `"always"`; `"never"` is invalid for them.
6. Non-sensitive fields use `revealPolicy: "never"`; reveal policy is meaningful only for sensitive values.
7. Select and multi-select fields require non-empty bounded option lists. Other types must not define select options.
8. Defaults, when present for non-sensitive fields, must satisfy the field type and validation rules.
9. Validation rules are closed and linear-time. Supported named validators are `ascii`, `lowercase-ascii`, `alphanumeric-ascii`, `hostname`, `ipv4`, and `base64url`; arbitrary user-supplied regular expressions or executable validators are forbidden.
10. Minimum/maximum length and numeric bounds cannot contradict each other. Text validation maxima cannot exceed the shared 1,048,576-byte secret/text ceiling.

### Collection and value invariants

1. Each credential has at most 1,000 active template values, 1,000 item-only field definitions, 1,000 item-only values, and 10,000 archived field values under the legacy item schema.
2. Each serialized field value has the legacy aggregate ceiling of 4,194,304 bytes. Multiple-value content has at most 10,000 elements and unique element IDs.
3. Required fields must have a present, type-valid value. `missing`, `empty`, and `inapplicable` do not satisfy `required`.
4. Collection-type cardinality must match the definition. Environment entry keys are unique within an environment-map value.
5. Used element lifecycle markers are valid only for `recovery-code-list`; other field types must not silently accept used-element state as active reusable content.
6. `port` values are integers 1–65,535. `json` values must parse as JSON. `url` values must parse and obey allowed schemes when configured. Select values must be configured options. Sensitive textual values use secret scalar classification; non-sensitive textual values use text scalar classification.
7. Attachment and item references must resolve through the owning credential's reference lists. Dangling references, self-references, duplicate references, or references outside the vault fail closed.
8. Active field IDs/stable keys are unique across template and custom fields within the credential. Archived IDs/keys are unique and disjoint from active fields.
9. Copy sequences, when preserved for compatibility, may reference only active stable keys. Copy-sequence schema presence does not imply a completed copy-sequence workflow.
10. Type/sensitivity conversion cannot be smuggled through validation by deleting and recreating within one opaque edit unless the response and history explicitly expose archive/recreate semantics.

## `credential_reveal_field` (`OP-CRED-005`)

```text
CredentialRevealFieldRequest {
  context: CredentialOperationContext
  credential: CredentialSelector
  field: FieldSelector
  releaseContext: {
    interface: "cli" | "tui" | "desktop" | "agent"
    confirmation: explicit confirmation state when required
    agentOrExecutionAuthority: typed authority context when invoked by execution/agent
  }
}
```

Response:

```text
CredentialRevealFieldResponse {
  credentialId: CredentialId
  fieldId: FieldId
  stableKey: StableFieldKey
  valueState: "present" | "empty"
  value: secret-bearing zeroizing response value when state is present
  emptyValue: explicit zero-length compatibility value when state is empty
  revealedAt: Timestamp
  warnings: static residual-risk warnings
}
```

Rules:

1. Reveal is a secret-bearing explicit operation, never a flag interpretation of ordinary show/list output.
2. Authorization is evaluated freshly before decryption or release. If the encrypted format requires decrypting a larger vault payload to reach the field, plaintext remains memory-confined and only the authorized field is released.
3. Explicit deny rules win. Expired, revoked, exhausted, malformed, ambiguous, inactive, or unavailable authority denies.
4. `revealPolicy: "never"` hard-denies the operation. `confirm` requires explicit operator confirmation. `timed` may govern interface re-masking but cannot erase terminal output, scrollback, screenshots, or copied/processed machine output.
5. `reauthenticationPolicy` is enforced according to the session boundary: `always` requires fresh authentication for every reveal; `after-lock` requires reauthentication after lock; `never` is valid only for non-sensitive fields and therefore is not a sensitive reveal bypass. **Current implementation limitation:** the field stores and projects `reauthenticationPolicy`, but no session-reauthentication or policy/grant evaluator is wired yet, so `always`/`after-lock` are currently metadata rather than enforced gates.
6. Missing, inapplicable, unreadable, archived, or malformed values do not produce partial plaintext. Legacy compatibility can explicitly reveal the `empty` state as a zero-length value byte-for-byte; that empty state is still not a present empty secret scalar and remains non-injectable under the execution contract. Implemented as `RevealedFieldValue::Empty`; reveal of any other non-present state is a typed not-found failure.
7. Reveal responses are the only field responses that may carry plaintext. Audit/log/progress/error output records redacted metadata only.
8. Agent and execution callers receive no special bypass. Their operation kind, exact authority, and field identity are inputs to the same evaluator.

## `credential_copy_field` (`OP-CRED-006`)

```text
CredentialCopyFieldRequest {
  context: CredentialOperationContext
  credential: CredentialSelector
  field: FieldSelector
  releaseContext: same authority/confirmation model as reveal
  clipboard: {
    clearAfterSeconds: optional bounded timeout
  }
}
```

Response:

```text
CredentialCopyFieldResult {
  credentialId: CredentialId
  fieldId: FieldId
  stableKey: StableFieldKey
  copied: true
  clearAfterSeconds: integer?
  clearScheduled: boolean
  warnings: static residual-risk warnings
}
```

Rules:

1. Copy uses the same authorization-before-decryption rules as reveal. `copyPolicy: "never"` hard-denies; `confirm` requires explicit confirmation.
2. The secret is written only to the platform clipboard adapter. It is not included in the response, broad desktop event, log, audit entry, process argument, shell command, or persistent frontend state.
3. CLI copy is available only when a documented platform clipboard adapter exists and is appropriate for the invocation environment. Headless or unsupported platforms return typed unsupported failure; there is no fallback to printing/revealing the secret.
4. Clipboard clearing is best-effort where the platform supports it. Clipboard managers, other applications, synchronous clipboard owners, screenshots, operating-system history, and user paste behavior can retain copies. Responses and interface copy must not claim guaranteed erasure.
5. Copying the legacy explicit `empty` state is not approved by current evidence because an empty clipboard write is indistinguishable from clipboard clearing and is not injection-compatible secret material. It returns typed unsupported/no-value failure unless a future compatibility decision explicitly defines it. Implemented: `copy_field` on an empty value returns the typed unsupported outcome and `confirmed`/`auto_clear_seconds` are honored inside the Rust service boundary.
6. If clipboard write outcome is uncertain, the result is typed ambiguous rather than success. Cancellation after a successful clipboard write cannot undo exposure; cancellation before write produces no copy.

## Revision and concurrency behavior

- Fields are mutated only as part of the parent credential item inside the authoritative vault payload transaction.
- `expectedCredentialRevision` is mandatory for field mutation. There is no field-level last-write-wins merge.
- If two clients edit different fields of the same credential concurrently, the second compare-and-write receives a revision conflict unless the backend can serialize both as distinct complete item revisions without lost updates. Interfaces must reload rather than merge secret values client-side.
- Reveal/copy do not mutate the credential, but they re-read authoritative credential, field, policy, grant, and session state at decision time. Stored denies apply live.
- Generated writes and restore operations follow the same parent item revision rules. Recovery-code lifecycle updates, if implemented later, are mutations rather than side effects hidden inside reveal/copy.

## Cancellation and ambiguity behavior

1. Secret input cancellation is failure, not empty success. Mixed secret input channels are ambiguous and reject.
2. Cancellation before commit produces no active field mutation. Cancellation after compare-and-write submission follows `CREDENTIAL_AMBIGUOUS_COMMIT` behavior in [credentials.md](credentials.md).
3. Cancellation after reveal or clipboard copy cannot revoke exposure. Interfaces may re-mask or schedule best-effort clipboard clearing but must not claim erasure.
4. Ambiguous field labels are never authoritative. Stable-key lookup is exact within one credential; duplicate active keys are payload corruption and fail closed. Legacy canonical references must round-trip exactly.
5. If a selector matches a template field and a custom field, that is schema corruption, not a user-resolvable tie. The operation fails closed as integrity/ambiguous state.

## Typed error categories

These categories extend the common mapping in [credentials.md](credentials.md). They are typed detail categories, not new process exit codes.

| Typed category | Meaning | Stable external class/exit |
| --- | --- | --- |
| `FIELD_VALIDATION` | malformed definition/value/type/bounds/control input | `USAGE_ERROR` / 2 |
| `FIELD_NOT_FOUND` | active field missing | `CREDENTIAL_MISSING` / 11 |
| `FIELD_AMBIGUOUS` | selector or stored state is ambiguous | `USAGE_ERROR` / 2 for input ambiguity; integrity class for corrupt payload state |
| `FIELD_NO_VALUE` | explicit release cannot be satisfied because the value is missing/inapplicable/unreadable, or copy was requested for an explicit empty value | `CREDENTIAL_MISSING` / 11 |
| `FIELD_TEMPLATE_IMMUTABLE` | attempt to edit/remove template definition or migrate template fields | `USAGE_ERROR` / 2 or unsupported detail according to invocation |
| `FIELD_TYPE_IMMUTABLE` | attempted in-place type/sensitivity change | `USAGE_ERROR` / 2 |
| `FIELD_REFERENCE_INVALID` | dangling/self/duplicate/out-of-vault reference | `USAGE_ERROR` / 2 for input; integrity class for authenticated corrupt state |
| `FIELD_AUTHORIZATION_DENIED` | field policy/policy/grant denies reveal/copy/use | `AUTHORIZATION_DENIED` / 12 |
| `FIELD_COPY_UNSUPPORTED` | clipboard/platform capability unavailable | `UNCLASSIFIED_FAILURE` / 1 until the external error contract gains a precise unsupported class |
| `FIELD_INTEGRITY` | authenticated field/template/payload binding invalid | `SECURITY_INTEGRITY_FAILURE` / 16 |

## Interface availability

| Interface | Target availability | Current factual state |
| --- | --- | --- |
| CLI | field list/show/edit through credential adapters, explicit reveal, generation-into; copy only with platform clipboard support | Implemented subset: `kavrix credential field add|list|get|edit|remove`, `field set|list|get|remove` structured adapters, `credential show --reveal`, `credential field get --reveal|--copy`, `field set|list|get|remove` structured adapters, and the legacy `field get/list/remove/set` compat routes dispatch to `CredentialService`; generation-into remains deferred. |
| TUI | guided typed fields, masked display, explicit reveal/copy confirmation, archived-field visibility | Implemented subset: the Ratatui credential manager exposes field list/add/update, masked detail rendering, reveal overlay, and clipboard copy; field remove/reorder and archived-field browsing are not yet exposed. |
| Desktop | accessible typed forms, masked values, explicit reveal/copy dialogs, no plaintext persistence in frontend state | Implemented subset: `credential_field_add`/`field_update`/`field_remove`/`field_reorder`/`reveal_field`/`copy_field` typed IPC plus React credential field UI; jsdom evidence only. |

Interface-specific convenience validators may improve form feedback but never replace Rust validation or authorization.

## Non-goals and deferred boundaries

- No independent field database, per-interface field service, or second secret engine.
- No user-defined template lifecycle; template field migration is blocked pending separate approval.
- No folder behavior, folder inheritance, or field authorization inheritance from folders/internal groups.
- No attachment lifecycle, TOTP generation, SSH/cloud execution, certificate validation, or copy-sequence workflow merely because schema types exist.
- No arbitrary user-supplied regular expressions, executable validators, network validation, or shell expansion.
- No plaintext secret arguments, environment convenience input, plaintext temporary files, broad clipboard events, or frontend persistent plaintext state.
- No guarantee that copying/revealing can be undone or that zeroization removes every operating-system, allocator, terminal, webview, swap, crash-artifact, or child-process copy.

## Acceptance and test-plan requirements for implementation

Implementation evidence must include schema round trips for every field type, sensitive/public classification tests, `templateValues` versus `itemFields`/`itemValues` placement tests, duplicate/shadowing rejection, cardinality and boundary tests, archived-field disjointness, dangling reference rejection, required-field behavior, exact legacy canonical-reference tests, authorization-before-decryption regression tests, reveal/copy confirmation tests, clipboard-unsupported no-fallback tests, cancellation and ambiguous-commit tests, revision-conflict/concurrent-edit tests, plaintext-canary scans, and cross-interface equivalence evidence where interfaces exist.
