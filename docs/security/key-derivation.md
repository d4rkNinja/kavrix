# Key derivation

**Status:** implemented and compatibility-reviewed for supported database formats.

## Argon2id

Passphrase key files use Argon2id version 0x13 with a 16-byte random salt and 32-byte output. Persisted admitted parameter ranges are 65,536–262,144 KiB memory, 3–10 passes, 4–16 lanes. Current production writes use 64 MiB, 3 passes, and 4 lanes. Untrusted values outside admitted bounds are rejected before allocation. New passphrases are bounded to 1 MiB.

## HKDF-SHA-256

Purpose derivation uses HKDF-SHA-256 with fixed versioned domain strings. Supported container domains include portable-key wrapping, owner-key-slot protection, key-file key encryption, share-file key encryption, revision-anchor authentication, metadata digest domains, and key-file checksum domains. Domains must be transcribed byte-exactly, including permanent `credvault/…` and `kavrix/…` families, `/v1` suffixes, and trailing NUL bytes where present.

## Prohibitions

Keys are never derived by ad hoc string concatenation or hashing labels together. A derived key is not reused across unrelated purposes. Users cannot select derivation algorithms or weaken persisted parameters through ordinary settings.
