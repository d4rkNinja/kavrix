# Project and environment compatibility

## Data-format evolution

Product Projects, Environments, Execution records, and Usage events are additive optional collections in the encrypted vault payload. They were introduced with payload schema version 4. Reads of older payloads (versions 1-3) succeed through serde defaults and produce empty collections.

Writing any project/environment/usage mutation validates the whole payload and writes version 4. Older Kavrix builds that only understand versions 1-3 must not be expected to read a vault after such a write. Keep a protected backup before first use of the new schema in a valuable vault.

No migration rewrites existing credential data, custom fields, folders, tags, notes, history, policy references, grants, encryption formats, or revision anchors.

## What is deliberately not migrated

- Credential folders are never reinterpreted as Projects.
- Legacy `projectContexts` in the vault payload remain credential-routing compatibility data; they are not product Projects and are not converted automatically.
- Credential fields of type `EnvironmentMap` are unrelated compatibility field types and are not converted automatically.
- Environment-map credentials can be imported deliberately through the `.env`/project workflows after explicit user approval.
- Legacy audit events are not merged into the new usage collection.

## Identity preservation

Project and environment IDs are opaque and stable. Renames update display/normalized names but preserve IDs, so credential references, policies, and historical usage remain bound to the same entity. Credential references bind credential and field identities, not names; a deleted credential becomes an invalid reference rather than silently resolving a same-named replacement.

## Deletion semantics

Project/environment deletion is refused while execution or usage history references the record, and while managed executions are non-terminal. Deleting a project never deletes ordinary credentials it references. Credential deletion is tombstoned by the credential service; affected environment references then fail validation and execution fails closed.

## Rollback

Rolling back to a pre-v4 Kavrix build after writing project/usage data is not supported. Restoring an earlier vault backup is the supported recovery path and discards later project/usage writes. MongoDB and file backends share the same encrypted payload format, so the same limits apply to both.

## Verification limits

Compatibility parsing of older payload versions is covered by Rust tests where present. Real legacy-vault fixture migration, MongoDB replica-set evidence, and cross-platform evidence remain incomplete unless recorded in the feature specifications.
