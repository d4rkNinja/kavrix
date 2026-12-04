# Legacy key compatibility

**Status:** database-owner key-file compatibility subset implemented; portable/recovery copy-string formats remain deferred.

## Owner key version 1

Rust reads and writes the exact ten-line `KAVRIX DATABASE KEY` armor, strict ASCII/LF shape, canonical Argon2id derivation field, canonical unpadded base64url nonce/ciphertext/tag, canonical JSON AAD, database/key-slot binding, owner-only file protection, and 256 KiB bound.

## Local share key version 2

Rust writes version 2 with payload `flag || u32be anchor length || 32-byte portable key || optional canonical anchor metadata`. First successful use compares the bootstrap to the fully authenticated observed database state, creates the missing anchor only for exact equality, and consumes the bootstrap by protected rewrite.

## Legacy operations preserved or adapted

- `db key create` remains the compatibility route for share-key creation.
- `db key status` remains an authenticated verification-style compatibility route.
- Hidden/additive `key` routes provide modern lifecycle naming.
- `key copy`/`key rewrap` compatibility adapters delegate to the same centralized service as `key copy`/`key change-passphrase`; no duplicate lifecycle logic exists.

## Not yet compatible/deferred

- Recovery-based owner replacement (`OP-KEY-008`) is Feature 12.
- Portable `cvk1_` and recovery `cvr1_` copy-key checksum/armor workflows are not implemented in this phase.
- Multi-user sharing, per-vault sharing, revocation, and team collaboration are explicitly out of scope.
