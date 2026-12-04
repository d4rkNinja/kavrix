# Revision integrity

**Status:** implemented for owner-key anchored database state in file storage; live MongoDB and cross-platform evidence remain required.

## Anchor format

The persisted anchor is canonical JSON plus one LF, at most 128 KiB, with `format`, `version`, `databaseId`, `databaseRevision`, `catalogMetadataDigest`, `vaultHeads`, and `authenticationTag`. The HMAC key is HKDF-SHA-256 over the database root with a 32-byte zero salt and info `kavrix/database-revision-anchor/v1`; HMAC-SHA-256 covers the canonical logical envelope including domain/format/version.

## Comparison rules

Verification rejects database-id mismatch, database revision rollback, equal-revision catalog digest changes, vault revision rollback, equal-revision vault digest changes, malformed metadata, missing anchors, unsafe anchor files, and invalid authentication tags. Vault deletion is acceptable only at a strictly newer database revision. Exact-vault-set mode rejects vault additions/removals and is required for ordinary owner access.

## Runtime integration

Unlock authenticates the key file, owner slot, catalog, selected vault, and exact anchor equality. Credential mutations advance the anchor after vault-document compare-and-write. Vault create/rename/remove advance it after their database/vault transaction. Runtime mutations hold a cooperating-process revision-transition lock across the commit/verification/publication sequence. Share-bootstrap reconciliation acquires that lock only when unconsumed bootstrap material can mutate local state, then re-reads database/vault state inside the lock and requires exact logical equality before healing/consumption. File-backed databases use `<data-file>.transition.lock`; MongoDB profiles currently use the key file's `<key-file>.database-anchor.transition.lock` because the server transaction is the storage-side atomic mechanism. That MongoDB rendezvous is key-file-scoped, not database-scoped, so cross-key-file MongoDB concurrency is explicitly not claimed. Failure after a committed store mutation invalidates the invocation context and reports ambiguity rather than falsely implying rollback.

Version-2 share keys carry a one-time snapshot bootstrap. First unlock may create a missing anchor only when bootstrap metadata exactly equals the authenticated current state; consumption rewrites the key file without bootstrap material.

## Limitations

The store write and anchor write are not one distributed transaction. Cooperating-process transition locking now serializes the runtime commit/anchor sequence, and anchor publication is protected and atomic at the file level, but a crash or I/O failure between those writes remains an ambiguous committed mutation. Writers that bypass Kavrix locks are outside the cooperating-process guarantee and are detected only when revision/digest re-verification observes their effects. Exact legacy lock parity is not claimed without independent legacy evidence.
