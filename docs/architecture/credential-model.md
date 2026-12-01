# Credential model architecture

## User-facing model

```text
Vault
├── Credential
├── Credential
└── Optional folder
    ├── Credential
    └── Credential
```

Folders are labels/organization only. Tags cross-cut folders. Names are display labels, not security identity. Policies, grants, canonical references, history, and migration mappings bind stable credential/field IDs wherever possible.

## Target aggregate

`Credential` owns stable identity, vault identity, display name, template/type, typed fields, optional folder path, tags, notes, expiration/rotation metadata, timestamps, current revision, bounded snapshot history, and policy references. Sensitive fields are secret containers until explicitly authorized release.

## Legacy mapping

- Legacy item -> credential.
- Legacy field -> field.
- Legacy note -> encrypted note.
- Legacy context/service path -> optional folder path and/or preserved metadata.
- Legacy flat name -> credential display/legacy-compatible identifier; `/` inside a flat name is data, not automatically a folder separator.
- Legacy item history -> snapshots bound to stable identity.

Ambiguities and duplicate names must be reported, never merged automatically. Detailed migration behavior is in `docs/migration/credential-model-migration.md`.

## Persistence design

One credential aggregate, field model, repository contract, and encryption path serve all templates. Templates are schemas/presentation metadata, not separate persistence engines. Structured payload v2 compatibility and older-client rejection remain migration concerns.
