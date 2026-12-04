# Cryptographic engine architecture

**Status:** implemented foundation for the database-container feature family; cross-platform and independent third-party review claims are not made.

## Boundary

Kavrix has one inward cryptographic primitive boundary, `CryptoPrimitives` in `src/security/crypto/mod.rs`, and one production implementation, `RustCryptoPrimitives` in `src/infrastructure/crypto/mod.rs`. Feature modules use typed database/vault/key-file operations layered over that boundary. They do not import `chacha20poly1305`, `argon2`, `hkdf`, `hmac`, or `sha2` directly.

## Fixed primitive suite

- XChaCha20-Poly1305-IETF detached AEAD, 32-byte keys, 24-byte nonces, 16-byte tags.
- Argon2id version 0x13 with persistence-boundary limits 65,536–262,144 KiB, 3–10 passes, 4–16 lanes, 16-byte salts, 32-byte outputs.
- HKDF-SHA-256 for domain-separated key derivation.
- HMAC-SHA-256 for database revision anchors.
- SHA-256 for applicable integrity digests.
- Operating-system CSPRNG through `getrandom`.

The maximum persisted detached-envelope plaintext/ciphertext input remains 16,777,224 bytes. No user-facing setting selects algorithms, nonce sizes, tag sizes, or weaker fallback modes.

## Layering

1. `security/crypto` defines primitive contracts, sizes, bounds, and uniform primitive error categories.
2. `infrastructure/crypto` implements those contracts with pinned reviewed RustCrypto crates and contains primitive known-answer and negative tests.
3. `modules/database/crypto` owns versioned database envelopes, binary authenticated associated data, metadata digests, and root-key wrapping.
4. `modules/database/keyfile` owns owner/share key-file armor versions 1 and 2.
5. `modules/database/anchor` owns revision-anchor logical comparison, publication, and exact-state verification helpers.
6. `modules/key` owns user-facing key lifecycle orchestration; `modules/security` owns read-only inspection and active verification composition.

## Failure behavior

Malformed envelopes, wrong keys, wrong passphrases, tampered tags, incorrect associated data, unsupported versions, rollback/fork evidence, and unsafe files fail closed. Plaintext is not released before AEAD verification. Interface adapters receive typed categories and sanitized messages rather than cryptographic internals.

## Current limitations

Memory zeroization is best-effort, not proof against allocator reuse, swap, crash artifacts, webview copies, or operating-system memory inspection. Anchor publication after a successful store commit is atomic at the protected-file level but is not a single cross-backend transaction; failure is treated as an ambiguous committed mutation and invalidates the runtime context. Cross-process anchor transition locking is not yet equivalent to the legacy anchored-mutation lock design.
