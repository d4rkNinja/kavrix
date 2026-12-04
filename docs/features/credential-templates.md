# Credential templates

**Feature IDs:** `KAV-CRED-005` (primary), `KAV-CRED-001`, `KAV-CRED-004`, `KAV-CRED-007`  
**Specification status:** target specification; built-in registry implemented in the shared Rust service

## Purpose and user problem

Users need guided, correctly-shaped credential forms for common secret types without learning the field model. One shared Rust template registry drives validation and dynamic forms in every interface. Templates are declarative schemas, not separate credential implementations.

## Existing implementation status

`BUILTIN_TEMPLATES` in `src/modules/credential/templates.rs` defines 16 immutable built-in templates consumed by `CredentialService` (`list_templates`, `template_details`, `validate_template_draft`). Template-owned field schemas are persisted through internal legacy groups; template-owned values live in the item's `templateValues`. User-defined reusable template persistence is deliberately unsupported and fails closed with `TEMPLATE_UNSUPPORTED`. Interface adapters render from this registry only.

## Proposed improvements

- Route every interface's create/edit forms through `template_details` schema instead of hard-coded field lists.
- Surface `validate_template_draft` as a pre-submit check so interfaces can show aggregated, sanitized findings without mutating the vault.
- Keep lifecycle verbs honest: typed `TEMPLATE_UNSUPPORTED` outcomes until user-defined template persistence is approved, rather than silent no-ops.

## User journeys

- A user runs `kavrix template list`, inspects `template show login`, then creates a credential in any interface by picking the `login` template and filling `username`/`password` through the same schema.
- A script pipes `--definition-stdin` into `kavrix credential create`, or calls `template validate` first to collect all draft issues in one round trip.
- A desktop user searches the template picker; the React layer renders the dynamic form exclusively from `template_get` IPC output.

## Built-in registry

| Key | Display name | Category | Fields |
| --- | --- | --- | --- |
| `generic-secret` | Generic secret | secret | `value` (required, sensitive), `notes` |
| `api-key` | API key | secret | `api_key` (required, sensitive), `key_id`, `url`, `expires_at` |
| `access-token` | Access token | secret | `token` (required, sensitive), `token_type`, `expires_at`, `url` |
| `login` | Login | identity | `username` (required), `password` (required, sensitive), `url`, `totp_seed`, `email` |
| `database` | Database | database | `host` (required), `port`, `database`, `username`, `password` (sensitive), `connection_uri` |
| `connection-string` | Connection string | database | `connection_uri` (required, sensitive), `username`, `password` |
| `environment-variables` | Environment variables | application | `variables` (required environment map) |
| `oauth-credentials` | OAuth credentials | identity | `client_id` (required), `client_secret` (required, sensitive), `access_token`, `redirect_url` |
| `cloud-credentials` | Cloud credentials | cloud | `access_key_id` (required), `secret_access_key` (required, sensitive), `session_token`, `region` |
| `ssh-credentials` | SSH credentials | identity | `host` (required), `port`, `username`, `private_key` (sensitive), `public_key` |
| `certificate` | Certificate | certificate | `certificate` (required), `private_key` (sensitive), `chain`, `expires_at` |
| `totp-secret` | TOTP secret | identity | `seed` (required, sensitive), `issuer`, `account` |
| `recovery-codes` | Recovery codes | recovery | `codes` (required, sensitive, repeatable) |
| `json-credential` | JSON credential | secret | `json` (required, sensitive) |
| `secure-text` | Secure text | secret | `text` (required, sensitive, multiline) |
| `custom` | Custom credential | custom | none; requires at least one inline custom field |

Every template declares schema version 1 at this milestone and permits inline custom fields. Registry detail is authoritative in `templates.rs`; this table must be updated with any registry change.

## Business rules

- Templates select required/optional fields, default field types, sensitivity, reveal/copy policy defaults, validation constraints, and ordering — they never own plaintext, ciphertext, or per-vault state.
- Persisted credentials bind the exact template key and schema version used at creation (`templateId`/`templateVersion`); registry changes never mutate existing credentials.
- Required template fields must carry a value at creation; optional fields may remain missing.
- Template list/show/draft-validate do not require vault unlock; they expose only non-secret registry data.
- User-defined reusable templates are not approved: create/edit/duplicate/remove return the typed `TEMPLATE_UNSUPPORTED` outcome (`UNCLASSIFIED_FAILURE` exit 1 in CLI), never `UNIMPLEMENTED` and never success.
- Legacy `builtInKey` metadata is compatibility data only; the deterministic `service.template.<key>.v<version>` group binding is authoritative.

## Domain entities

`TemplateSpec`, `TemplateFieldSpec`, `CredentialTemplateMetadata`, `CredentialTemplateDetail`, `CredentialTemplateFieldDetail`, `TemplateDraftRequest`, `CredentialDraftValidation`, `CredentialValidationIssue`.

## Request and response contracts

`docs/contracts/templates.md` is authoritative: `credential_template_list` (`OP-CRED-016`), `credential_template_show` (`OP-CRED-017`), `credential_template_validate` (`OP-CRED-019`). Draft validation aggregates sanitized issues (`INVALID_NAME`, `TEMPLATE_NOT_FOUND`, `CUSTOM_FIELDS_NOT_ALLOWED`, `INVALID_FIELD_KEY`, `DUPLICATE_FIELD_KEY`, `UNKNOWN_TEMPLATE_FIELD`, `INVALID_VALUE`, `REQUIRED_FIELD_MISSING`, `INVALID_FIELD_DEFINITION`) and never echoes submitted values.

## Validation rules and permissions

Registry keys are lowercase hyphenated 1–64 byte identifiers; versions are positive integers; only closed named validators are representable; sensitive fields cannot carry defaults. Interfaces must not invent template fields or loosen registry constraints.

## CLI, TUI, and desktop interactions

- **CLI** — `kavrix template list|show|validate` and guided selection inside `kavrix add`/`credential create`; lifecycle verbs return the typed unsupported outcome.
- **TUI** — template picker inside the create flow uses the same registry.
- **Desktop** — `template_list`/`template_get`/`template_validate` IPC drives the searchable picker and dynamic forms; no TypeScript template registry exists.

## Service dependencies

`CredentialService` is the sole consumer of `BUILTIN_TEMPLATES`; it depends on the datastore port for template-bound group persistence and on the unlock state for any operation that touches vault content. Interfaces depend on `credential::service` composition (CLI/TUI) or the credential IPC namespace (desktop); registry listing and draft validation themselves need no storage and no unlock.

## Edge cases and failure scenarios

Unknown keys, malformed keys, unknown/mismatched embedded group versions, required-field gaps, duplicate keys, custom fields where disallowed, and registry-integrity failures all fail closed; `validate_builtin_templates` asserts registry coherence at unlock and test time.

## Compatibility considerations

Legacy embedded group templates remain item/group compatibility data, never reusable registry entries. `service.template.<key>.v<version>` and `field.<template>.<key>` identities are the documented binding; see `docs/migration/credential-model-migration.md`.

## Acceptance criteria

- One shared registry; zero interface-local registries.
- Dynamic forms render only from `template_details` schema.
- Draft validation is side-effect-free and sanitized.
- Unsupported lifecycle operations fail with typed outcomes.

## Test scenarios

Registry coherence validation, per-template create/reveal round trips, draft-validation aggregation, unknown version/key rejection, and plaintext-canary scans on registry output.
