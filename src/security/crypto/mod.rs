//! Cryptographic primitive contracts.
//!
//! These traits are the inward dependency-inversion boundary for secret
//! protection primitives. Implementations live in `infrastructure` behind
//! reviewed cryptographic libraries; feature modules orchestrate them without
//! implementing primitive cryptography themselves. No vault I/O happens here.
//!
//! All implementations must satisfy the legacy primitive inventory:
//!
//! - XChaCha20-Poly1305-IETF detached tags, 32-byte keys, 24-byte nonces,
//!   16-byte authentication tags;
//! - Argon2id passphrase derivation (memory 65,536–262,144 KiB accepted at the
//!   local boundary, 3–10 passes, 4–16 lanes, 16-byte salt, 32-byte output);
//! - HKDF-SHA-256 domain-separated wrapping;
//! - HMAC-SHA-256 revision anchors and keyed metadata digests;
//! - SHA-256 digests;
//! - OS-backed secure randomness.

use crate::security::secrets::SecretBytes;

/// Key bytes accepted by the authenticated-encryption primitive.
pub const AEAD_KEY_BYTES: usize = 32;
/// Nonce bytes for XChaCha20-Poly1305-IETF.
pub const AEAD_NONCE_BYTES: usize = 24;
/// Detached authentication tag bytes.
pub const AEAD_TAG_BYTES: usize = 16;
/// Symmetric key bytes used across the vault/database key hierarchy.
pub const KEY_BYTES: usize = 32;
/// Argon2id salt bytes in persisted derivations.
pub const ARGON2ID_SALT_BYTES: usize = 16;
/// HKDF-SHA256 salt bytes in persisted derivations.
pub const HKDF_SALT_BYTES: usize = 32;
/// Maximum plaintext/ciphertext bytes in legacy persisted detached-AEAD
/// envelopes: floor(22,369,632 base64url characters * 3 / 4).
pub const MAX_ENVELOPE_CIPHERTEXT_BYTES: usize = 16_777_224;
/// Minimum Argon2id memory accepted at the persistence boundary (KiB).
pub const ARGON2ID_MIN_MEMORY_KIB: u32 = 65_536;
/// Maximum Argon2id memory accepted at the persistence boundary (KiB).
pub const ARGON2ID_MAX_MEMORY_KIB: u32 = 262_144;
/// Minimum Argon2id passes accepted.
pub const ARGON2ID_MIN_PASSES: u32 = 3;
/// Maximum Argon2id passes accepted.
pub const ARGON2ID_MAX_PASSES: u32 = 10;
/// Minimum Argon2id lanes accepted.
pub const ARGON2ID_MIN_PARALLELISM: u32 = 4;
/// Maximum Argon2id lanes accepted.
pub const ARGON2ID_MAX_PARALLELISM: u32 = 16;

/// Whether serialized Argon2id parameters are inside the accepted legacy
/// persistence boundary. Validation must happen before memory allocation.
#[must_use]
pub fn argon2id_parameters_supported(memory_kib: u32, passes: u32, parallelism: u32) -> bool {
    (ARGON2ID_MIN_MEMORY_KIB..=ARGON2ID_MAX_MEMORY_KIB).contains(&memory_kib)
        && (ARGON2ID_MIN_PASSES..=ARGON2ID_MAX_PASSES).contains(&passes)
        && (ARGON2ID_MIN_PARALLELISM..=ARGON2ID_MAX_PARALLELISM).contains(&parallelism)
}

/// Cryptographic primitive failure. Variants deliberately carry no detail
/// that could differentiate a wrong key from tampered ciphertext beyond the
/// authentication boundary, and never carry secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// Caller supplied input outside the primitive contract: wrong key,
    /// nonce, salt, tag, or output lengths, or parameters outside accepted
    /// bounds. This is a caller defect, not an authentication signal.
    #[error("cryptographic input is outside the supported contract")]
    InvalidInput,
    /// Authentication, verification, or decryption failed. Wrong keys,
    /// tampering, and context mismatches deliberately share this shape.
    #[error("cryptographic authentication failed")]
    AuthenticationFailed,
    /// The reviewed backend itself failed to complete a valid operation.
    #[error("cryptographic operation failed")]
    OperationFailed,
}

/// Cohesive reviewed-primitive backend boundary.
///
/// One substitution boundary covers the whole primitive set so tests and
/// platform adaptations replace a single backend rather than a lattice of
/// independent objects. Implementations must be thread-safe, stateless across
/// calls, and must not retain copies of key or plaintext material beyond the
/// call (residual copies inside library internals are documented in the
/// secret-lifecycle assessment).
pub trait CryptoPrimitives: Send + Sync {
    /// Fills the buffer with OS-backed secure randomness.
    ///
    /// # Errors
    /// Returns [`CryptoError::OperationFailed`] when the operating system
    /// randomness source fails.
    fn fill_random(&self, buffer: &mut [u8]) -> Result<(), CryptoError>;

    /// Generates `length` bytes of OS-backed secure randomness.
    ///
    /// # Errors
    /// Returns [`CryptoError::OperationFailed`] when randomness fails or the
    /// requested length exceeds the accepted bound.
    fn random_bytes(&self, length: usize) -> Result<SecretBytes, CryptoError> {
        if length > 1024 {
            return Err(CryptoError::InvalidInput);
        }
        let mut bytes = vec![0u8; length];
        self.fill_random(&mut bytes)?;
        Ok(SecretBytes::new(bytes))
    }

    /// Encrypts with XChaCha20-Poly1305-IETF and returns
    /// `(ciphertext, detached tag)`.
    ///
    /// `key` must be exactly 32 bytes. Implementations must reject empty
    /// plaintext when the persisted envelope contract does (envelope call
    /// sites pass non-empty plaintext).
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidInput`] for wrong key length or
    /// [`CryptoError::OperationFailed`] on backend failure.
    fn xchacha20poly1305_seal(
        &self,
        key: &[u8],
        nonce: &[u8; AEAD_NONCE_BYTES],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; AEAD_TAG_BYTES]), CryptoError>;

    /// Verifies and decrypts XChaCha20-Poly1305-IETF detached ciphertext.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidInput`] for wrong key length and
    /// [`CryptoError::AuthenticationFailed`] for wrong keys, tampering, or
    /// additional-data mismatch without differentiation.
    fn xchacha20poly1305_open(
        &self,
        key: &[u8],
        nonce: &[u8; AEAD_NONCE_BYTES],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; AEAD_TAG_BYTES],
    ) -> Result<SecretBytes, CryptoError>;

    /// Derives a key with Argon2id (version 0x13). Parameters are validated
    /// against the accepted persistence boundary before any memory is
    /// allocated.
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidInput`] when parameters are outside the
    /// accepted range or salt is not 16 bytes.
    fn argon2id_derive(
        &self,
        passphrase: &[u8],
        salt: &[u8],
        memory_kib: u32,
        passes: u32,
        parallelism: u32,
        output_len: usize,
    ) -> Result<SecretBytes, CryptoError>;

    /// Derives key material with HKDF-SHA-256 (RFC 5869 extract+expand).
    ///
    /// # Errors
    /// Returns [`CryptoError::InvalidInput`] when `output_len` exceeds the
    /// RFC 5869 expansion bound.
    fn hkdf_sha256(
        &self,
        ikm: &[u8],
        salt: &[u8],
        info: &[u8],
        output_len: usize,
    ) -> Result<SecretBytes, CryptoError>;

    /// Computes HMAC-SHA-256 over `message` with `key`.
    ///
    /// # Errors
    /// Returns [`CryptoError::OperationFailed`] on backend failure.
    fn hmac_sha256(&self, key: &[u8], message: &[u8]) -> Result<[u8; 32], CryptoError>;

    /// Computes a SHA-256 digest.
    fn sha256(&self, data: &[u8]) -> [u8; 32];
}

#[cfg(test)]
mod tests {
    use super::{AEAD_KEY_BYTES, AEAD_NONCE_BYTES, AEAD_TAG_BYTES, ARGON2ID_SALT_BYTES};

    #[test]
    fn constants_match_legacy_primitive_inventory() {
        assert_eq!(AEAD_KEY_BYTES, 32);
        assert_eq!(AEAD_NONCE_BYTES, 24);
        assert_eq!(AEAD_TAG_BYTES, 16);
        assert_eq!(ARGON2ID_SALT_BYTES, 16);
    }
}
