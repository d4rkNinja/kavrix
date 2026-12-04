# Authenticated encryption

**Status:** implemented for supported database, vault, key-file, and recovery-kit envelopes.

The suite uses detached XChaCha20-Poly1305-IETF with 32-byte keys, random 24-byte nonces, and 16-byte authentication tags. Decryption authenticates the envelope before plaintext is released. No unauthenticated-decryption or weaker fallback path is exposed.

Database envelopes use exact binary AAD framing. Key-file and recovery-kit envelopes use canonical JSON AAD. Canonical JSON is compact, recursively key-sorted, rejects duplicate keys, and uses unpadded base64url for binary fields. Strict canonical re-encoding is part of parsing compatibility.

Envelope validation rejects malformed versions, incorrect nonce/tag/key lengths, oversized inputs, trailing data where prohibited, tampering, wrong identities, wrong purposes, and malformed associated data. Tests must cover both positive fixtures and adversarial mutation.
