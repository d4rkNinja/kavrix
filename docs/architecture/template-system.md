# Template system architecture

## Registry location

The unified credential template registry is the compiled-in `BUILTIN_TEMPLATES` table in `src/modules/credential/templates.rs`. It is immutable registry data inside the shared Rust business layer — not a database catalog, not a user-editable document, and not replicated in any interface.

`validate_builtin_templates()` asserts registry coherence (16 templates, unique keys, unique field IDs, closed field types) at service unlock and in tests; a broken registry fails closed rather than degrading.

## Composition model

Each `TemplateSpec` is static schema: identifier, display name, description, category, schema version, and a `TemplateFieldSpec` table (key, label, description, field type, required, sensitive, repeatable, copyable, search/preview flags, copy/reveal/reauthentication/export policy, sort order).

Templates never own values, persistence, or interface behavior. They parameterize one shared credential aggregate.

## Legacy wire binding

Persistence projects the simplified model onto the legacy structured payload:

- `service.template.<key>.v<version>` — deterministic internal group identity per template/version.
- `field.<template-identity>.<key>` — deterministic template field identity.
- `instantiate_template_group` materializes the internal group (name = template display name) carrying the field definitions inside `group.template.fields`.
- Template-owned values are stored on the item's `templateValues` array keyed by those field IDs.

Internal groups are compatibility structure — hidden from the user-facing folder/credential vocabulary and never used as authorization containers.

## Service operations

- `list_templates()` → `CredentialTemplateMetadata` summaries (no unlock required).
- `template_details(id)` → `CredentialTemplateDetail` — the full secret-free field schema used to generate interface forms.
- `validate_template_draft(request)` → aggregated sanitized `CredentialValidationIssue` findings; side-effect-free (uses a fixed draft timestamp and never persists).
- `create_template`/`update_template`/`remove_template` → `UnsupportedTemplatePersistence`; user-defined reusable templates are deliberately out of scope and must never return success.

## Interface consumption

CLI prompt/template selection, the Ratatui template picker, and the React `TemplatePicker`/dynamic `CredentialFieldRenderer` all render exclusively from `list_templates`/`template_details`. No TypeScript or interface-local registry may exist.

## Versioning and compatibility

Persisted credentials carry `templateId`/`templateVersion` matching the internal group binding; reload validates the binding and fails closed on mismatch (`TEMPLATE_INTEGRITY`). Registry evolution appends new versions rather than silently mutating persisted credentials. Legacy `builtInKey` is optional compatibility metadata and never overrides the deterministic binding.
