# Key-management contract

**Status:** implementation contract for the Feature 11 subset implemented in Rust.

## Shared service

All interfaces must use `KeyService`; interface adapters must not parse armor, derive keys, wrap roots, or write protected key files independently.

## Operations

| Operation | Typed service operation | Auth input | Result |
|---|---|---|---|
| `OP-KEY-001` / `key_verify_file` | `KeyService::verify` | current key passphrase | stage-specific secret-free verification metadata |
| `OP-KEY-002` / `key_status` | `KeyService::status` | none | structural redacted status; authentication `not-run` |
| `OP-KEY-003` / `key_copy_file` | `KeyService::copy_protected_key` | source passphrase + destination passphrase/confirmation | protected-copy receipt |
| `OP-KEY-004`/`OP-KEY-005` | `KeyService::change_passphrase` | current + new passphrase/confirmation | rewrap receipt explicitly marked not rotation |
| `OP-KEY-006` / `key_create_share_bootstrap` | `KeyService::create_share_key` | owner passphrase + share passphrase/confirmation | version-2 whole-database share receipt |
| `OP-KEY-008` / `key_replace_owner_from_recovery` | `KeyService::reset_passphrase_with_recovery` | recovery-kit file + recovery passphrase + new passphrase/confirmation | verified owner-replacement receipt explicitly marked not database-root rotation |

Recovery slots are not rewrapped on catalog-only revision advances: their authenticated embedded revision must never exceed the containing database revision, but equality with the current catalog revision is not required. For MongoDB profiles, recovery reset currently requires the profile owner key file rather than a divergent override because cooperating-process transition locking is profile-key scoped. Uncertain owner-slot commit outcomes are conservatively reported as ambiguous rather than as safely retryable storage failure.

`OP-KEY-007` share bootstrap use is represented by first owner-context unlock through `CredentialService`: a matching bootstrap creates the missing anchor, is consumed exactly once by protected rewrite, and subsequent unlocks use the anchor. `OP-KEY-008` is implemented as recovery-authenticated owner-key replacement: recovery material cannot reveal the forgotten portable owner key, so the service generates a fresh portable key and owner slot, commits a new database revision, replaces the selected/profile owner key file in place, and advances owner/recovery revision anchors. Database root keys, vault root keys, encrypted payloads, and the recovery slot are not rotated; existing ciphertext snapshots outside the database cannot be erased.

## Request rules

- Passphrases travel only through protected stdin frames, masked prompts, or typed secret IPC fields; never argv or ordinary metadata.
- New master/authentication key-file passphrases are 8 bytes through 1 MiB, single-line, and confirmation must match exactly. Recovery-kit passphrases remain stronger: 16 bytes through 1 MiB. Unlock accepts arbitrary-length input within the 1 MiB bound and fails uniformly.
- Destination paths are protected-file destinations. Existing destinations require explicit overwrite where supported.
- Profile selection is explicit or resolves the registry default/sole profile.
- MongoDB operations require an invocation-scoped URI; it is never persisted in the profile registry.

## Response rules

Responses may include public database/slot identifiers, format versions, protected-file paths, revisions, vault counts, warnings, and explicit verification booleans. They must not include portable keys, root keys, derived keys, passphrases, decrypted credentials, or reusable authentication material.

## Error semantics

Validation, missing file/profile, conflict, authentication, binding, integrity, unsafe filesystem state, storage failure, post-commit ambiguity, unsupported operation, and internal failure are separate typed categories for operator remediation. Categories never expose secrets. Authentication does not reveal whether armor, passphrase, or slot authentication failed beyond the documented verification stage boundary.
