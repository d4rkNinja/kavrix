# Cryptographic formats

**Status:** migration-critical target specification. The exact legacy source/tests/fixtures are authoritative; summaries are not enough.

## Required primitive inventory

- XChaCha20-Poly1305-IETF detached tags, 24-byte nonces, 16-byte tags, versioned authenticated envelopes.
- Argon2id: memory 65,536–262,144 KiB, passes 3–10, parallelism 4–16, 16-byte salt, 32-byte vault-material output.
- HKDF-SHA-256 domain-separated wrapping.
- HMAC-SHA-256 revision anchors.
- SHA-256 executable fingerprints.
- OS-backed secure randomness.

## Domain-string caution

Mechanical extraction found 121 domain-like literals in legacy crypto/schema/key-file code. Many include exact `/v1` suffixes and some include trailing NUL bytes. Examples: `kavrix/session-unlock-aad/v1`, `kavrix/authorization-state-aad/v1`, `kavrix/database-backup-aad/v1`, `kavrix/vault-export-aad/v1`, `credvault/portable-key-checksum/v1\0`. Both `credvault/…` and `kavrix/…` families are permanent compatibility data. The Rust port must mechanically transcribe and test them.

## Portable key armor

Unprotected portable key files are exactly 7 strict ASCII LF-terminated lines; protected files exactly 17 lines with fixed-order headers, maximum 16,384 bytes. Protected-file AAD is the ASCII serialization of armor/header content, not generic JSON. Binding may be `unbound` or bound to exact vault/key slot IDs.

## Compatibility rule

Any format change is a versioned migration, never a silent reinterpretation. Known-answer vectors must cover positive, wrong-key, tamper, context-swap, truncation, malformed armor, canonical serialization, and rollback cases.

## Implemented database-owner key armor correction

The legacy inventory above refers to portable `cvk1_`/`cvr1_` copy-string ecosystems. The database owner/share key-file implementation added in this phase uses a distinct ten-line `KAVRIX DATABASE KEY` armor documented in `key-file-security.md`: exact version `1` or `2`, database/key identifiers, fixed protection label, canonical derivation, nonce, ciphertext, tag, maximum 256 KiB, and one trailing LF. Version 2 carries the local whole-database bootstrap payload described there. Do not conflate these files with the seven/seventeen-line portable-key copy armor formats, which remain deferred compatibility work.
