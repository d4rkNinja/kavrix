# Field system architecture

## One field abstraction

`CredentialField` in `src/modules/credential/domain.rs` is the single field model shared by template-owned and custom fields: stable field ID, stable `FieldKey`, label, description, `CredentialFieldType`, `FieldOrigin` (`Template`|`Custom`), required flag, sensitivity, cardinality, `ValidationConstraints`, sort order, and copy/reveal/reauthentication/export policy metadata. Secret-free `FieldValueState` (`Missing`|`Empty`|`Present{redacted,elementCount}`|`Inapplicable`|`Unreadable`) is the only value representation ordinary responses may carry.

## Closed type enum

`CredentialFieldType` is a closed enum (text, secret, username, password, api-key, token, url, connection-uri, email, number, boolean, date, multiline-text, json, private-key, public-key, certificate, totp-seed, recovery-codes, environment-map) with deterministic `legacy_wire_name`/`from_legacy_wire_name` mapping. Interface adapters must not invent types.

## Persistence placement

- Template-owned definitions live in the internal group's `template.fields`; their values in `item.templateValues`.
- Custom definitions live in `item.itemFields`; their values in `item.itemValues`.
- Removed custom fields move to `item.archivedFieldValues` with their original value — archive, not destruction.

`find_field` resolves a stable key across both partitions; key uniqueness across the union is enforced as `DuplicateFieldKey`.

## Value pipeline

`FieldValueInput` (typed input: text/secret/number/boolean/multiple-text/multiple-secret/recovery-codes/environment-map) → `present_value_from_input` → legacy `{version:1,state:"present",content:{cardinality,…}}` wire value. `MaskedUpdate<T>` (`Keep`|`Replace`|`Clear`) drives edits; `Clear` writes the explicit `empty` state and is rejected on required fields. Validation is the closed named-validator/bounded-constraint set — no executable user validation.

## Sensitivity and policy

`inherently_sensitive()` types (password, api-key, token, secret, private-key, totp-seed, recovery-codes, connection-uri, environment-map) default to sensitive and cannot be downgraded in the wire schema. Policy bits (`copyable`, `copyPolicy`, `revealPolicy`, `reauthenticationPolicy`, `exportPolicy`) are enforced at release boundaries inside the service — reveal and copy evaluate `revealPolicy`/`copyPolicy` before plaintext release (the vault payload must still be decrypted to reach the value), and `never`/`confirm` semantics are fail-closed. `reauthenticationPolicy` is stored and projected but is not yet evaluated: no session-reauthentication or policy/grant evaluator is wired, so `always`/`after-lock` are currently metadata.

## Bounds

≤100 combined template+custom active fields on new simplified writes (the legacy payload validator still accepts up to 1,000 per class), ≤1MiB text values, ≤4MiB serialized field values, ≤1,000 multi-value elements on new writes (legacy validator accepts up to 10,000), ≤10,000 archived field values, ≤16 allowed schemes, inverted min/max rejected, names/keys validated by `validate_name`/`validate_label`/`validate_field_key`. These implemented bounds are narrower than some target-contract ceilings and are recorded as deltas in `docs/contracts/credentials.md`.

## Ordering

`reorder_fields` applies a complete active-key ordering within each storage partition (template `templateValues` order, custom `itemFields` sort order); partial or unknown key sets reject.
