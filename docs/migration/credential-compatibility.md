# Credential compatibility

**Audience:** operators and reviewers verifying that the simplified credential model preserves legacy data and command behavior.

## Data projection

The simplified `Vault → Credential (+optional folder)` model is projected onto the legacy structured vault payload; no new store or schema was introduced.

| Simplified model | Legacy wire representation |
| --- | --- |
| Credential | `items[]` entry (`item_<uuid>`), `templateId`/`templateVersion` bound to the internal group |
| Credential template | internal group `service.template.<key>.v<version>` carrying `template.fields` |
| Template field | `field.<template-identity>.<key>` in the group template |
| Custom field | item-local `itemFields`/`itemValues` (`field_<uuid>`) |
| Removed custom field | `archivedFieldValues` entry retaining the original value |
| Vault | `vaults[]` document; `project.default` context + `service.default` group are the flat compatibility projection |

`parse_structured_payload` accepts the canonical `groups` spelling and the legacy transitional `services` spelling (fail-closed on divergence) and enforces referential coherence — version, revisions, timestamps, field IDs, group/context bindings — before any projection is emitted. Malformed, ambiguous, or corrupt records fail closed; nothing is merged or rewritten silently.

## Command addressing

- `CredentialReference::Name` resolves exact active item titles; multiple matches → `Ambiguous`.
- `CredentialReference::Structured{context,service,item}` preserves legacy `--context/--service/--item` addressing for `item *` and `field *` adapters: context resolves by `projectContexts[].name`, service by `groups[].name` under that context, item by title under that group. Missing segments → `NotFound`; multiple matches → `Ambiguous`.
- New-template groups are named after the template display name (e.g. a `login` credential is addressable as `--context "Default project" --service "Login" --item <title>`).

## Behavioral deviations (recorded)

- `credential_remove` is a non-permanent tombstone in the simplified model (`deletedAt` set, record retained); exact legacy hard-delete semantics are a separate approved decision, not silently folded in.
- `add --overwrite` preserves credential identity by replacing the primary value field on single-value templates; it does not destroy/recreate the item.
- `context *`, `service *`, and `note *` management commands remain deferred (`item history list|show|restore` are wired) — they belong to organization, notes, and history feature modules, not this feature.
- User-defined reusable template lifecycle verbs return `TEMPLATE_UNSUPPORTED` (`UNCLASSIFIED_FAILURE`/1) per contract — not `UNIMPLEMENTED`, not success.
- Every credential command now accepts the documented stdin secret channels (`--passphrase-stdin`, `--mongo-uri-stdin`, `--value-stdin`, `--values-stdin`, `--definition-stdin`); plaintext secret arguments are still rejected.

## Identity stability

Item IDs, field IDs, and stable keys are preserved across rename, reorder, and edit; `MaskedUpdate` keep/replace/clear semantics guarantee an untouched field's stored value is never rewritten. Policies, grants, and future references bind IDs — never display names — so rename does not rebind authority.

## Concurrency and storage locking

Every credential mutation re-reads and re-authenticates the vault payload, revalidates the full structured payload, checks the expected revision and vault-wide name uniqueness inside the same boundary, bumps the vault revision by exactly one, and publishes through `store.update_vault` compare-and-write. The file store holds a cooperating-process `<data-file>.lock` flock (`O_NOFOLLOW`, `0o600`, stale-lock adoption via owner pid) for the whole read/check/publish sequence on Unix; on non-Unix platforms lock acquisition is unsupported and `update_vault` fails closed rather than risking a lost update. A store result classified ambiguous locks the invocation state instead of retrying. This is compatibility-relevant because legacy writers that do not take the lock are still detected through digest/revision re-verification, but true multi-writer serialization is only guaranteed between cooperating Rust processes.

## Evidence

`src/infrastructure/credential_integration_test.rs` exercises real `LocalDatabaseStoreFactory` vaults end-to-end (create/read/update/reveal/remove/duplicate/custom-field lifecycle/reorder/cross-vault/corruption-fail-closed, draft validation, clipboard copy, structured-path resolution). `database_format_tests.rs` and `legacy_format_fixture_tests.rs` pin wire compatibility. All artifacts live under `target/kavrix-test-tmp/` and are removed at test end.
