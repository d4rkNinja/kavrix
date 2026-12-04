# Key-file security

**Status:** implemented for database owner key armor version 1 and local-share armor version 2.

## Armor

Both formats are exactly ten strict printable-ASCII LF-terminated lines:

1. `-----BEGIN KAVRIX DATABASE KEY-----`
2. `Version: 1` or `Version: 2`
3. `Database-ID: …`
4. `Key-ID: …`
5. `Protection: argon2id+xchacha20-poly1305`
6. `Derivation: …`
7. `Nonce: …`
8. `Ciphertext: …`
9. `Tag: …`
10. `-----END KAVRIX DATABASE KEY-----`

The file is at most 256 KiB and has exactly one trailing LF. Derivation is canonical unpadded base64url of canonical JSON and must re-encode byte-exactly.

## Protection

Argon2id derives a 32-byte wrapping key. XChaCha20-Poly1305 uses a random 24-byte nonce and canonical-JSON AAD binding domain, format, version, database id, key-slot id, protection string, and derivation. Version 1 plaintext is exactly the 32-byte portable key. Version 2 plaintext is `presence flag || u32be anchor length || portable key || optional canonical bootstrap metadata`.

## Validation

Malformed ASCII/line shape, unsupported versions, invalid identifiers, noncanonical derivation/base64, bad nonce/tag/ciphertext lengths, unsupported KDF parameters, wrong binding, wrong passphrase, tampering, malformed v2 payload lengths, malformed bootstrap schema/canonicalization, oversized files, symlinks, broad permissions, and unsafe destinations fail closed.

## Lifecycle rules

- Writes use fresh salt/nonce and owner-only protected publication.
- New passphrase inputs require at least 16 bytes; unlock accepts arbitrary-length input and fails uniformly.
- Rewrap is not root-key rotation and does not revoke separately copied files.
- Copy retains the same authority and receives its own authenticated anchor.
- Share bootstrap is consumed on first successful matching unlock. Existing invalid anchors are never overwritten by bootstrap material.

## Residual risks

A copied key remains valid until owner-key replacement/root rotation semantics are implemented. Same-user malware, memory inspection, swap, keyloggers, and compromised hosts are outside the protection claim. Cross-process bootstrap-consumption locking is not yet equivalent to the legacy one-shot token/lock design and remains a documented limitation.
