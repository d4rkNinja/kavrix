# Cryptographic compatibility

**Status:** implementation-level compatibility record. This file distinguishes source transcription, Rust roundtrip evidence, fixture verification, and remaining proof gaps.

## Implemented compatibility targets

- Detached XChaCha20-Poly1305-IETF envelope parameters and byte layout.
- Argon2id derivation serialization and admitted parameter bounds.
- HKDF-SHA-256 owner/slot/keyfile domain wrapping.
- HMAC-SHA-256 revision anchors.
- Canonical compact key-sorted JSON and canonical unpadded base64url.
- Database schema v1/v2/v3 binary AAD framing and metadata digest domains.
- Owner key-file armor version 1.
- Local whole-database share key-file armor version 2, including one-time bootstrap semantics.
- Local encrypted-file container framing and Mongo document payload decoding.

## Evidence classes

`Implemented` means code exists. `Rust verified` means deterministic Rust tests pass locally. `Legacy verified` means a legacy-produced artifact or independently generated vector was consumed/compared. `Platform verified` requires evidence on the named platform.

Current verified local evidence includes database/vault/onboarding integration tests and owner key lifecycle tests. Independent legacy-generated v2 vectors remain a required evidence gap; do not claim full cross-implementation proof from symmetric Rust roundtrips.

## Intentional deviations and boundary decisions

- Internal typed error categories expose remediation stages; secret-bearing details remain collapsed. This is a documented hardening deviation from one uniform legacy error string.
- Recovery-slot lifecycle and multi-slot verification remain Feature 12 scope.
- Root-key rotation is not implemented and passphrase rewrap must never be described as rotation.
- Portable `cvk1_`/`cvr1_` copy-string formats remain outside the implemented database-owner-key lifecycle subset.
