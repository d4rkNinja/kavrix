# Credential template contracts

**Feature IDs:** `KAV-CRED-005` and `KAV-CRED-006`  
**Operation IDs:** `OP-CRED-016`, `OP-CRED-017`, and `OP-CRED-019`  
**Status:** target application contract plus an implemented subset. The shared Rust service now implements the 16-entry built-in registry (`list_templates`, `template_details`, `validate_template_draft`) and typed unsupported user-template persistence; CLI `template` routes, the TUI template picker, and desktop `template_*` IPC consume it. Legacy 0.3.4 contains internal structured-template schema support but no complete user-facing unified template workflow. Evidence is macOS-only unit/integration/jsdom subsets and the full gate sweep is pending rerun; this document is not release or cross-platform verification evidence.

## Ownership and approved boundary

The shared credential service owns template resolution and validation. The built-in template registry is versioned registry data inside the shared Rust business layer, not a user-editable database, a second credential engine, a frontend copy of business rules, or a persisted user-template catalog.

The approved persistence boundary is deliberately narrow:

1. simplified credentials remain projections onto legacy structured item payloads;
2. template-owned field definitions are embedded through internal legacy groups and their `template.fields` payload;
3. template-owned field values are stored in the owning item's `templateValues` array;
4. custom fields are never template fields and use `itemFields`/`itemValues` as specified in [credential-fields.md](credential-fields.md);
5. internal groups are hidden compatibility structure. They are not folders, services in user-facing terminology, reusable template documents, or authorization containers;
6. user-defined reusable template persistence is not approved. Template create/update/delete/publish/share/import/export/migrate lifecycle operations are typed unsupported or blocked, not fake successes.

The legacy `builtInKey` enum cannot represent the full target registry. It is compatibility metadata only and is not authoritative. A target projection must use a deterministic, collision-resistant, documented binding from built-in `TemplateKey` plus `TemplateVersion` to the internal legacy template identity. When a legacy `builtInKey` representation exists it may also be written for compatibility; when none exists it must be omitted rather than mapped to a misleading enum value. Reloaded target credentials must validate that binding and the embedded field definitions against the exact built-in registry version. Schema-valid legacy custom templates that predate this model are projected as `legacy-custom` compatibility data, never as reusable registry entries.

## Built-in registry identity

Registry keys are stable machine identifiers. Display names are presentation labels and may be localized only in interface layers; keys and versions are contractual.

| Template key | Display name | Status | Semantic boundary |
| --- | --- | --- | --- |
| `generic-secret` | Generic secret | Implemented (v1) | one required sensitive `value` plus optional `notes` |
| `api-key` | API key | Implemented (v1) | API key material (`api_key` required) and safe identifying metadata |
| `access-token` | Access token | Implemented (v1) | access-token material, optional token-type/expiry/issuer metadata |
| `login` | Login | Implemented (v1) | username/password-style sign-in fields plus optional URL/email/TOTP seed |
| `database` | Database | Implemented (v1) | host/port/database/user/password or connection-string fields |
| `connection-string` | Connection string | Implemented (v1) | one sensitive connection URI plus optional account material |
| `environment-variables` | Environment Variables | Implemented (v1) | environment-entry map values |
| `oauth-credentials` | OAuth credentials | Implemented (v1) | OAuth client identifier/secret and optional token/redirect metadata |
| `cloud-credentials` | Cloud Credentials | Implemented (v1) | cloud access-key material and region/session metadata |
| `ssh-credentials` | SSH credentials | Implemented (v1) | SSH host/username/private+public key material; storage is not an SSH workflow |
| `certificate` | Certificate | Implemented (v1) | certificate and optional private-key/chain/expiry material; storage is not certificate validation |
| `totp-secret` | TOTP Secret | Implemented (v1) | TOTP seed storage only; not code generation |
| `recovery-codes` | Recovery Codes | Implemented (v1) | recovery-code list with legacy lifecycle semantics |
| `json-credential` | JSON Credential | Implemented (v1) | structured JSON material stored as one sensitive field |
| `secure-text` | Secure text | Implemented (v1) | secure multiline content as one sensitive field |
| `custom` | Custom credential | Implemented (v1) | no template-owned fields; requires at least one inline custom field |

This table now records the implemented version-1 registry snapshot fixed in code-reviewable data at `src/modules/credential/templates.rs` (`BUILTIN_TEMPLATES`, exactly 16 entries, `schema_version: 1`, validated by `validate_builtin_templates()`). It supersedes the earlier proposed key inventory (`secret`, `ssh-key`, `secure-note`, `custom-credential`, and the absence of `oauth-credentials`/`generic-secret`/`secure-text`/`custom` spellings); persisted credentials written against the implemented keys must not be silently re-keyed. Any field addition, removal, type change, sensitivity change, policy change, or reorder requires an explicit registry version decision in this document. There is no silent in-place upgrade of existing credentials.

The earlier Stage 2 open decisions are now resolved in code as follows: the version-1 field inventory is the static `TemplateFieldSpec` table per template above, and the deterministic binding from template identity to internal legacy identities is `service.template.<id>.v<schemaVersion>` for the internal group id, `template.<id>` for the legacy template id, and `field.<id>.<field-key>` for template field ids (recorded in `docs/architecture/template-system.md`). This binding is deterministic and documented; its formal contract sign-off remains an orchestrator decision, not a verified property.

A registry entry conceptually contains:

```text
CredentialTemplateDefinition {
  key: TemplateKey
  version: positive integer
  displayName: non-secret label
  description: bounded non-secret text
  fields: TemplateFieldDefinition[]
  presentation: presentation metadata only
  compatibility: {
    legacyBuiltInKey: optional exact legacy enum representation
    legacyTemplateBinding: deterministic internal binding rule
  }
}

TemplateFieldDefinition {
  stableKey: StableFieldKey
  label: non-secret label
  type: FieldType
  required: boolean
  sensitive: boolean
  repeatable: boolean
  validationRules: closed validation rules
  copyPolicy: "never" | "allowed" | "confirm"
  revealPolicy: "never" | "timed" | "confirm"
  reauthenticationPolicy: "never" | "after-lock" | "always"
  exportPolicy: "never" | "encrypted-only" | "guarded"
  sortOrder: unique nonnegative integer
}
```

The full definition must satisfy the field invariants in [credential-fields.md](credential-fields.md). Template registry data is not secret, but it is security-relevant because it controls sensitivity, reveal, copy, export, and validation behavior. Interfaces must not invent additional template fields or loosen registry constraints.

## Operation contracts

### `credential_template_list` (`OP-CRED-016`)

```text
CredentialTemplateListRequest {
  includeAllVersions: boolean default false
}

CredentialTemplateListResult {
  templates: CredentialTemplateSummary[]
  registryRevision: opaque registry revision/key-set metadata
}

CredentialTemplateSummary {
  key: TemplateKey
  version: positive integer
  displayName: string
  description: string
  fieldCount: SafeCount
  sensitiveFieldCount: SafeCount
  customFieldsAllowed: boolean
  usableForCreate: boolean
  blockedReason: safe static reason?
}
```

The operation is implemented as `list_templates`/`template_list` (CLI `template list`, desktop `template_list`); it returns immutable built-in metadata without vault unlock. It must not enumerate legacy embedded group templates as if they were user-defined reusable templates. Machine output is stable, bounded, and control-safe.

### `credential_template_show` (`OP-CRED-017`)

```text
CredentialTemplateShowRequest {
  template: CredentialTemplateSelector
}

CredentialTemplateSelector = {
  key: TemplateKey
  version: positive integer?   # omitted means current latest for inspection only
}
```

Response:

```text
CredentialTemplateDetail {
  key: TemplateKey
  version: positive integer
  resolvedFromLatest: boolean
  displayName: string
  description: string
  fields: TemplateFieldDefinitionSummary[]
  customFieldsAllowed: boolean
  lifecycle: {
    createCredential: "planned"
    userTemplatePersistence: "unsupported"
    templateMigration: "blocked"
  }
}
```

Field summaries contain labels, keys, types, sensitivity, cardinality, validation, and policy metadata. They do not contain default sensitive values; sensitive defaults are forbidden by the field contract. If version is omitted, the response must state the exact resolved version. Persisted credentials never use floating `latest` as their template binding. Implemented as `template_details`/`template_get` (CLI `template show`, desktop `template_get`); the current response carries id, display name, description, category, `schema_version`, `custom_fields_allowed`, and per-field key/label/type/required/sensitive/repeatable/copyable/copy/reveal policy/sort order/validation constraints.

### `credential_template_validate` (`OP-CRED-019`)

`credential_template_validate` is a side-effect-free draft-validation operation. It is not template persistence validation and does not make user-defined templates supported.

```text
CredentialTemplateValidationRequest {
  template: CredentialTemplateSelector
  purpose: "create" | "edit"
  templateValues: FieldValueAssignment[]
  customFields: CustomFieldInput[]?
}
```

Response:

```text
CredentialTemplateValidationResult {
  valid: boolean
  template: { key, exactVersion }
  issues: TemplateValidationIssue[]
  normalizedSummary: {
    presentTemplateFieldKeys: StableFieldKey[]
    missingRequiredFieldKeys: StableFieldKey[]
    customFieldKeys: StableFieldKey[]
  }
}

TemplateValidationIssue {
  code: typed validation detail code
  field: StableFieldKey?
  message: safe redacted message
}
```

Validation checks at least:

1. exact template key/version existence and registry integrity;
2. unknown or duplicate template field keys;
3. required fields and cardinality;
4. value type, sensitivity, validation-rule, select-option, environment-map, reference-shape, and size conformance;
5. attempts to place template-owned values in custom-field storage or vice versa;
6. custom fields shadowing template field IDs/stable keys;
7. immutable type/sensitivity changes during edit validation;
8. control characters, resource bounds, malformed UTF-8/JSON/base64, and secret input channel shape.

The implemented `validate_template_draft` additionally enforces, in the same aggregated pass: optional draft name validation, the `custom` template requiring at least one inline custom field, the combined template+custom active field count bound (currently 100), the template's `custom_fields_allowed` flag, per-field value conformance through the same `present_value_from_input` pipeline used at write time, and sanitized issue codes (`INVALID_NAME`, `TEMPLATE_NOT_FOUND`, `REQUIRED_FIELD_MISSING`, `INVALID_FIELD_KEY`, `DUPLICATE_FIELD_KEY`, `UNKNOWN_TEMPLATE_FIELD`, `INVALID_VALUE`, `INVALID_FIELD_DEFINITION`, `CUSTOM_FIELDS_NOT_ALLOWED`).

Secret draft values are used only in memory for validation and are never returned, logged, persisted, or included in issue messages. Reference-existence checks that require reading a vault are not performed by this static registry operation; create/edit performs them at the authoritative credential boundary.

## Unsupported and blocked template lifecycle

The following operations are outside the approved boundary:

- user-defined template creation, update, deletion, publication, import, export, sharing, synchronization, or reuse across vaults;
- built-in template editing by users;
- template migration/version upgrade of existing credentials;
- copying a legacy embedded group template into a reusable catalog;
- treating internal groups as template folders or authorization scopes;
- frontend-only template registries or frontend validation that substitutes for Rust validation.

The target typed outcomes are:

| Lifecycle request | Typed outcome | Reason |
| --- | --- | --- |
| user-defined reusable template create/update/delete/publish/share/import/export | `TEMPLATE_UNSUPPORTED` | capability is not approved; implemented as `UnsupportedTemplatePersistence` → `UNCLASSIFIED_FAILURE` / 1 |
| built-in template mutation | `TEMPLATE_UNSUPPORTED` | registry is authoritative and immutable outside versioned product change; implemented the same way |
| credential template version migration | `TEMPLATE_BLOCKED` | requires a separately approved migration plan, conflict handling, fixtures, and compatibility decision |
| legacy custom template reuse as a reusable template | `TEMPLATE_UNSUPPORTED` | legacy embedded templates are item/group compatibility data only |
| malformed or registry-inconsistent embedded target template | `TEMPLATE_INTEGRITY` | fail closed rather than weakening validation |

Implemented mapping: `create_template`/`update_template`/`remove_template` all return `CredentialError::UnsupportedTemplatePersistence`, which the CLI maps to `UNCLASSIFIED_FAILURE` / exit 1 and desktop `template_create`/`template_update`/`template_remove` surface as the typed unsupported outcome. `template duplicate` routes to the same unsupported path. These are deliberate unsupported results, not `UNIMPLEMENTED` scaffold failures and not successes.

## Validation invariants

1. Registry keys are closed lowercase ASCII identifiers using hyphen-separated words, 1–64 bytes. Unknown keys reject.
2. Template versions are positive integers within the legacy semantic-version ceiling. Version zero, negative versions, unknown versions, and floating persisted references reject.
3. Every registry field uses the closed legacy field-type enum and stable-key rules in [credential-fields.md](credential-fields.md). User-supplied JavaScript/regex validators are forbidden; only the closed named validators are representable.
4. Field IDs and stable keys are unique within a template. Sort orders are unique. Required fields must be satisfiable by the field type and cannot require an impossible empty value.
5. Sensitive field types are sensitive; sensitive fields cannot have defaults or preview exposure and must require reauthentication after lock according to the field contract.
6. A template cannot require user-defined template persistence, arbitrary executable validation, network access, or interface-specific behavior.
7. Persisted target credentials must preserve the exact template version used at creation. Registry upgrades do not mutate them silently.
8. Internal group template identity/version must match the item's `templateId`/`templateVersion`. Any mismatch, duplicate projection identity, malformed binding, or incompatible payload version fails closed.
9. Legacy `builtInKey` is optional compatibility metadata. It must not override the exact registry binding or reclassify a mismatched template as built-in.
10. Template validation output never includes plaintext secret values, secret lengths unless explicitly classified safe, ciphertext, or raw backend errors.

## Revision, concurrency, and cancellation behavior

Built-in list/show operations concern static registry data and have no vault revision. If the registry itself is versioned by application release, responses expose only safe registry version metadata; there is no mutable per-vault registry revision.

Template validation is side-effect free and therefore has no write conflict. It may still be cancelled; cancellation before completion yields no partial success. Because validation is deterministic, there is no ambiguous commit. Draft validation does not reserve a credential name and does not prove that a later create will win a concurrent compare-and-write. Create/edit remains authoritative and can still fail with duplicate-name or revision-conflict errors.

Credential creation using a template follows the vault transaction rules in [credentials.md](credentials.md). Internal group creation/reuse and item creation are one vault mutation. A partial active group/item projection must not be exposed if the backend cannot complete the required publication boundary; ambiguity is reported according to the credential contract.

## Interface availability

| Interface | Target availability | Current factual state |
| --- | --- | --- |
| CLI | list/show/validate built-in templates as machine-safe inspection and draft validation | Implemented: `kavrix template list`, `template show <id>`, and `template validate --definition-stdin` dispatch to the service; `template create|edit|duplicate|remove` return the typed unsupported outcome. Evidence is compile/unit-level; no interactive PTY evidence. |
| TUI | guided template picker/forms using the same registry | Implemented subset: the Ratatui create flow renders a template picker and required-field prompts from `list_templates`/`template_details`; macOS unit evidence only. |
| Desktop | typed IPC template list/show/validate for guided forms | Implemented: `template_list`/`template_get`/`template_validate` typed IPC feed the React `TemplatePicker`/dynamic field renderer; `template_create`/`template_update`/`template_remove` return typed unsupported. jsdom evidence only. |

Interfaces may order/filter/display fields differently but must not change validation, sensitivity, registry keys, lifecycle support, or persistence semantics.

## Non-goals and deferred boundaries

- No user-defined reusable template catalog or template database.
- No cloud/SSH/certificate/TOTP operational workflow merely because a template stores related material.
- No automatic migration of legacy custom group templates into built-in templates.
- No template sharing, synchronization, marketplace, enterprise publication, or version downgrade.
- No folder behavior and no authorization inheritance from internal groups.
- No claims that schema presence equals implemented workflow breadth.

## Acceptance and test-plan requirements for implementation

Implementation evidence must include registry snapshot tests, exact key/version resolution, malformed/unknown registry rejection, legacy `builtInKey` compatibility cases, deterministic internal binding reload tests, `templateValues` placement tests, custom-field shadowing rejection, secret-canary scans of validation output/errors, unsupported-lifecycle typed-error tests, cancellation tests, and CLI/TUI/desktop equivalence tests when those interfaces exist. Template workflows are not verified without legacy structured payload fixtures and real storage conflict/concurrency evidence.
