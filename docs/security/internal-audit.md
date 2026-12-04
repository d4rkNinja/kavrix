# Internal security audit — Features 10/11

**Status:** living audit record. This is an internal review, not an independent third-party cryptographic audit.

## Audit inputs

Three inventory reviews established the baseline: cryptographic format compatibility, Feature 11 lifecycle semantics, and CLI/TUI/desktop adapter state. Their important findings are tracked in `.devin/agents/handoffs/feature-10-11-working-notes.md` until remediated or accepted.

## Implemented remediations in this phase

- Persisted identifiers in key-file armor are validated with legacy opaque-ID rules.
- Key-file serializers enforce new-passphrase minimum/maximum bounds while unlock accepts arbitrary candidate input and fails uniformly.
- Version-2 share-key armor, exact canonical bootstrap metadata, first-use anchor reconciliation, and one-time bootstrap consumption are implemented.
- Key operations use central protected filesystem creation/replacement/readback rather than independent writers.
- Key copies receive authenticated matching revision anchors.
- Anchor equality is enforced for ordinary owner access and advanced after committed mutations.
- Runtime root-key state is invalidated after post-commit anchor publication failure.

## Findings requiring continued review before completion

| ID | Severity | Finding | Status |
|---|---|---|---|
| F10-11-001 | High | Anchor publication is not one distributed transaction with Mongo/file mutation commits. | Partially remediated; cooperating-process transition locks now span runtime commit/anchor/bootstrap sequences, but crash/ambiguity between store commit and anchor publication is intrinsic and independent review remains pending. |
| F10-11-002 | High | Live MongoDB evidence for key verification/rewrap/copy/share/anchor advancement is not yet recorded. | Open. |
| F10-11-003 | Medium | Independent legacy-generated v2 share-key vectors and portable `cvk1_`/`cvr1_` vectors remain missing. | Open; Rust roundtrip/schema/adversarial tests are narrower than full cross-implementation proof. |
| F10-11-004 | Medium | Multi-recovery-slot behavior is not implemented; recovery lifecycle is deliberately deferred to Feature 12. | Boundary decision/open. |
| F10-11-005 | Medium | Raw native Tauri IPC probes, cross-platform native filesystem/ACL evidence, and desktop end-to-end proof must be separately executed and recorded. | Pending implementation/evidence. |
| F10-11-006 | Low | Internal typed error categories intentionally expose operation-stage remediation differences rather than legacy's completely uniform safe-read error. Secrets remain collapsed. | Accepted hardening deviation requiring final documentation. |
| F10-11-007 | High | File-backed vault creation/catalog updates previously performed revision-checked container replacement without the storage mutation lock. | Remediated locally: both operations now hold `<data-file>.lock`; regression coverage proves held locks produce conflicts. Independent re-review pending. |
| F10-11-008 | Medium | Protected-key overwrite previously accepted any owner-only regular file as a destination, including anchors/database artifacts. | Remediated locally: overwrite targets must parse as version-1 owner key armor bound to the same database; vault/anchor overwrite regression coverage passes. Independent re-review pending. |


No critical or high finding may be silently closed. Evidence must cite exact tests/probes and platforms.


## Independent re-review remediation round

The independent review returned one new high and four additional medium/low concurrency findings after the first remediation round. Current status:

| ID | Severity | Finding | Current status |
|---|---|---|---|
| F10-11-009 | High | Vault removal evaluated final/active/default/confirmation/revision predicates before entering the serialized section. | Remediated locally: predicates are revalidated after state/transition locking against freshly authenticated catalog/vault state, with default-vault registry state read under `profiles.json.lock`; deterministic stale active/confirmation regression passes. Independent re-review pending. |
| F10-11-010 | Medium | First-use share bootstrap used a storage snapshot captured before transition-lock acquisition. | Remediated locally: bootstrap reconciliation re-reads database/vault state inside the lock and requires exact logical equality before anchor healing/consumption. File-backend lock regression passes; deterministic race injection and MongoDB evidence remain absent. |
| F10-11-011 | Medium | MongoDB transition locking is key-file-scoped rather than database-scoped, and key lifecycle copy/share snapshots were not transition-locked. | Partially remediated: key rewrap/copy/share now acquire the same file-backend transition rendezvous and destination-scoped copy/share locks. MongoDB remains inherently limited because independent local key files/config directories have no shared database-scoped local lock rendezvous; this residual is explicit and MongoDB concurrency is not claimed. |
| F10-11-012 | Medium | Profile registry publication used split lock domains and unlocked writers. | Remediated locally: onboarding publication, profile mutations, and default-vault updates rendezvous on `profiles.json.lock`; held-lock regression passes. |
| F10-11-013 | Low | Zero-length crash-window lock files could remain permanently busy; onboarding collision validation omitted `<data>.lock`; copy overwrite retained a narrow validate/replace race. | First two remediated locally with regression/validation updates. Copy/share destinations now use destination-scoped locks for cooperating Kavrix processes, but non-cooperating same-user writers remain outside the lock threat model and exact legacy parity is unproven. |


## Final focused re-review verdict

A focused independent re-review confirmed the vault-removal, file-backed bootstrap, and registry-writer remediations for cooperating processes and found no new critical/high issue. Low residual items are the narrow pre-flock adoption race and stale default-vault availability write. MongoDB cross-key/cross-host locking and non-cooperating same-user writers remain explicit non-claims.
