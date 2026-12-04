# Credential model migration

**Status:** target migration specification  
**Legacy evidence:** pinned `main` commit `b98c9fc0bcb084c989eb44befbc62b19bc838302`  
**Primary implementation evidence:** `apps/cli/src/structured-vault-projection.ts`, `apps/cli/src/execution/reference-identity.ts`, `apps/cli/src/execution/secret-resolution.ts`, `packages/schemas/src/execution-reference.ts`

This document specifies how the legacy flat and context/service/item models migrate into the simplified Vault → Credential → optional Folder model without weakening authorization identity.

**Implementation status pointer:** the organization-migration subset of this target specification is implemented as the CLI-only `migrate preview`/`migrate apply` workflow with one fixed mapping rule (`context-service-folder-v1`), a migration-scoped verified backup, atomic single-mutation application, and a durable completion marker. Implemented behavior — including the fixed-mapping deviation from the operator-selectable policies in this document, the no-restore-workflow backup limitation, and the unmigrated legacy embedded notes — is documented authoritatively in [organization-migration.md](organization-migration.md). This document remains the target specification; where they conflict, the implementation document describes actual behavior.

## 1. Migration goals

1. Users must no longer need to understand contexts, services, or items.
2. Existing credentials, fields, notes, metadata, history, policies, grants, and execution references must continue to resolve to the same security object whenever the legacy format gives enough identity evidence.
3. Ambiguity must surface as a conflict, never as a silent merge or rebinding.
4. Migration must be inspectable, dry-runnable, backed up, explicitly confirmed, atomic where the backend supports it, and recoverable.
5. Compatibility behavior must be based on implementation evidence, not terminology preference.

## 2. Legacy models that must be handled

### 2.1 Legacy flat v2 payloads

Flat payloads contain a `records` map from exact names to secret values and timestamps. They do not carry folder, credential-ID, field-ID, policy identity, note, or structured history identity. Legacy flat commands operate through a compatibility projection into a default structured hierarchy.

### 2.2 Structured database payloads

Structured payloads contain project contexts, services/groups, items, fields, notes, attachments metadata, snapshots/history, execution policy, and policy candidates. The public legacy hierarchy is:

```text
database/vault
└── context
    └── service
        └── item
            ├── fields
            └── notes
```

### 2.3 Compatibility projection used by flat commands

The legacy implementation projects flat behavior through fixed compatibility identities:

- project context ID `project.default`
- project context name `Default project`
- environment `default`
- service/group ID `service.default`
- service/group name `Default service`
- template ID `template.default`
- value field ID `field.value`
- value field stable key `value`
- value field label `Value`

Only active items in that default service are visible to the flat projection. Non-default contexts/services/items are intentionally invisible to flat commands. Duplicate projected names are a collision and fail closed. Applying a flat snapshot requires the current projection to match exactly; otherwise the transition is ambiguous and fails closed.

## 3. Target mapping

| Legacy object | Target object | Required treatment |
| --- | --- | --- |
| database vault | Vault | Preserve vault identity and independent encryption |
| item | Credential | Preserve stable item identity as credential identity where present |
| item title | Credential display name | Label only; not security identity |
| field | Field | Preserve stable field key/ID and type |
| note | Encrypted credential note | Preserve sensitivity/pinning/archive state |
| context/service path | Optional folder path and/or preserved metadata | Do not require folders; do not lose original organizational evidence |
| flat record name | Credential display/legacy compatibility name | `/` is data, not automatically a folder separator |
| flat record value | Sensitive `value` field | Preserve injectability and empty-value restrictions |
| item snapshots/history | Credential version history | Preserve bounded authenticated ordering and restore semantics |
| expiration/rotation metadata | Credential metadata | Preserve exactly; expose as first-class metadata |
| execution policy | Vault-level authorization configuration | Never silently change during migration |

Folders are organizational labels. They must not become authorization containers merely because they replaced context/service path segments.

## 4. Execution-reference compatibility

Legacy structured execution references are exact canonical strings:

```text
field:<context>/<service>/<item>/<field>
```

Each component is independently encoded with JavaScript-compatible `encodeURIComponent`. The parsed reference must round-trip byte-for-byte or it is invalid. Compatibility rules extracted from implementation:

- exactly four path components after `field:`;
- each decoded component is 1–256 characters;
- components must not have leading/trailing whitespace;
- components must not contain C0 or DEL controls;
- the complete encoded reference must not exceed 256 characters;
- malformed percent escapes, wrong component counts, noncanonical encoding, or round-trip mismatch are invalid;
- `executionReferenceAliases` also exposes the unprefixed `context/service/item/field` alias for restrictive deny/reveal matching;
- a flat reference is any reference not starting with `field:`.

The compatibility projection can alias a flat credential name to the default structured reference only when the name can be encoded safely. Legacy names may contain lone surrogates or exceed URI/reference limits; those names remain flat-only rather than being coerced into invalid structured references.

A flat credential whose exact name collides with a structured `field:` reference is ambiguous and must fail closed. Structured references must resolve exact canonical context/service/item names; approximate or case-folded resolution is not compatibility.

## 5. Stable identity rules

1. When a legacy structured item/field already has a stable ID, migration must preserve it as the credential/field identity unless a format migration explicitly versions it.
2. When a legacy flat record is upgraded, the legacy implementation historically creates a fresh item ID because the flat format carries no stable identity. New migration tooling must record that generated mapping in the migration report.
3. Display names, folder paths, context names, service names, and item titles are labels. They must not become the sole authorization binding in the target model.
4. Policies, grants, canonical execution references, snapshots, and history must never silently resolve to a different credential or field.
5. Rename/move operations after migration must preserve credential and field IDs.
6. If exact preservation is impossible, write an explicit migration mapping containing legacy reference, legacy stable identity where present, new credential ID, new field ID, collision resolution, and operator confirmation state.

## 6. Conflict classes

Migration inspection must report at least these conflicts distinctly:

- duplicate credential display names within a resolution scope;
- collision between a flat credential name and a structured `field:` reference;
- slash-containing flat names that look like paths but are flat names;
- malformed or noncanonical legacy execution references;
- references with valid syntax but missing target context/service/item/field;
- duplicate projected flat names in the default compatibility service;
- multiple added/removed flat names making a rename ambiguous;
- renamed flat records whose values differ;
- items outside the default compatibility projection affected by flat-only operations;
- deleted/archived items or fields referenced by policies/grants;
- conflicting folder paths after context/service mapping;
- unsupported payload versions, including structured v2 read by older clients;
- corrupted history/snapshot chains or missing authenticated revisions;
- attachments or isolated legacy history ciphertext that cannot be rebinded by the selected transfer path;
- policy candidates or imported policies that must remain inert;
- vault execution-policy differences between source and destination.

No automatic merge is allowed merely because display names match.

## 7. Required migration workflow

### Step 1 — Inventory and inspect

Read source format without mutating it. Identify storage generation, payload version, vault identity, item/field/note/history counts, execution policy, references, policies, grants, attachments metadata, and unsupported artifacts.

### Step 2 — Validate format and authenticity

Decrypt/authenticate through the normal legacy-compatible path. Malformed schemas, authentication failure, rollback/fork evidence, unsupported versions, and corrupt identity chains fail before planning.

### Step 3 — Build migration plan

Produce a deterministic plan containing:

- source object identity and type;
- target credential/field/folder mapping;
- stable-ID preservation or generated-ID mapping;
- notes/history/metadata transfer decision;
- policy/grant/reference binding decision;
- conflicts requiring operator resolution;
- unsupported artifacts and required fallback;
- one-way-door warnings.

### Step 4 — Dry-run report

Render human and machine-readable dry-run output with counts, conflict classes, warnings, and exact objects by safe redacted identifier. Do not request destructive confirmation before the report is complete.

### Step 5 — Verified backup

Require a verified encrypted backup appropriate to the source generation before destructive migration. A structured export is not sufficient when it cannot preserve attachments or isolated history ciphertext; document the fallback precisely.

### Step 6 — Explicit confirmation

Require explicit operator confirmation that includes the migration scope and unresolved-risk summary. Non-interactive use requires documented exact input; no hidden prompt in automation.

### Step 7 — Atomic publication

Apply through the storage transaction/expected-revision mechanism. Multi-document mutations require a transaction-capable backend. If atomicity is impossible, the operation must use a documented staged/reconciliation format and fail closed rather than expose half-active authority.

### Step 8 — Post-migration verification

Re-read authoritative storage and verify counts, stable identities, reference resolution, policy/grant bindings, history ordering, execution-policy mode, and redacted sample workflows. Migration is not complete because write calls returned.

### Step 9 — Recovery guidance

Explain what was migrated, what was not, where the backup is, which artifacts remain legacy-compatible, whether older clients can read the result, and how to restore without resurrecting archived grants or accepting rollback.

## 8. Folder mapping policy

The default mapping is:

```text
context/service -> optional folder path
item title -> credential display name
```

This is a presentation mapping only. The implementation must preserve the original context/service names as migration metadata even when folders are omitted or normalized. Operators must be able to choose at least:

1. preserve context/service as folder path;
2. flatten into no folder while preserving metadata;
3. map context to folder and service to tag/metadata;
4. dry-run only, with no mutation.

Exact folder normalization rules remain an unresolved product decision when names contain `/`, control-like Unicode, duplicate whitespace, or case-only differences. Security-sensitive resolution must use IDs, not folder strings.

## 9. Compatibility fixtures required

Before implementation is marked verified, generate synthetic legacy fixtures covering:

- flat v2 vaults with normal, empty, slash-containing, whitespace-adjacent, very long, unicode, and malformed-surrogate names where representable;
- structured database containers with multiple contexts/services/items;
- every canonical field type and sensitive/public classification;
- notes, pinned notes, archived fields/notes/items;
- expiration/rotation metadata;
- snapshots/history at boundary counts;
- policies/grants referencing flat and structured identities;
- collision between flat names and structured references;
- duplicate projected names;
- payload v1/v2 differences;
- attachments metadata and isolated legacy history ciphertext limitations;
- file and MongoDB storage dumps;
- interrupted/partial migration artifacts where the format permits them.

Each fixture needs a plaintext manifest explaining expected plaintext structure without using real user secrets.

## 10. Acceptance criteria

- Dry-run detects every conflict class without mutating source storage.
- Stable structured item/field IDs survive migration wherever the format carries them.
- Generated mappings for flat records are explicit and auditable.
- Policy/grant/reference resolution is unchanged or explicitly remapped with operator-visible evidence.
- Archived grants are never resurrected by any restore/migration path.
- Migration can be rolled back through verified backup/restore procedures.
- File-backend and transaction-capable MongoDB-backend evidence exist before the workflow is marked verified.
- Older-client incompatibility and structured v2 one-way-door behavior are documented in user-facing migration output.
