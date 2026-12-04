//! Reviewed-cryptography adapter implementing [`security::crypto`].
//!
//! This adapter is the single implementation of the primitive inventory:
//! XChaCha20-Poly1305-IETF detached AEAD, Argon2id passphrase derivation,
//! HKDF-SHA-256, HMAC-SHA-256, SHA-256, and OS-backed randomness. It contains
//! no business logic, no format knowledge, and no vault I/O. Residual copies
//! of key material may remain inside library internals, allocator reuse, and
//! stack frames; the secret-lifecycle assessment documents that boundary.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::security::crypto::{
    AEAD_KEY_BYTES, AEAD_TAG_BYTES, ARGON2ID_SALT_BYTES, CryptoError, CryptoPrimitives,
};
use crate::security::secrets::SecretBytes;

/// Minimum Argon2id memory accepted at the local boundary (KiB). Matches the
/// legacy policy floor; the persistence schema ceiling is enforced by format
/// validation in the owning feature modules.
const ARGON2ID_MIN_MEMORY_KIB: u32 = 65_536;
/// Maximum Argon2id memory accepted at the local boundary (KiB). The legacy
/// local ceiling is deliberately stricter than the persistence schema so
/// untrusted files cannot drive excessive allocation.
const ARGON2ID_MAX_MEMORY_KIB: u32 = 262_144;
/// Minimum Argon2id passes accepted.
const ARGON2ID_MIN_PASSES: u32 = 3;
/// Maximum Argon2id passes accepted.
const ARGON2ID_MAX_PASSES: u32 = 10;
/// Minimum Argon2id lanes accepted.
const ARGON2ID_MIN_PARALLELISM: u32 = 4;
/// Maximum Argon2id lanes accepted.
const ARGON2ID_MAX_PARALLELISM: u32 = 16;
/// RFC 5869 maximum HKDF-SHA256 output bytes (255 * 32).
const HKDF_MAX_OUTPUT_BYTES: usize = 8_160;

/// Production cryptographic backend over reviewed Rust crates.
///
/// The type is stateless and thread-safe; construction is cheap and explicit
/// in the composition root.
#[derive(Debug, Clone, Copy, Default)]
pub struct RustCryptoPrimitives;

impl RustCryptoPrimitives {
    /// Constructs the backend. Performs no allocation or I/O.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl CryptoPrimitives for RustCryptoPrimitives {
    fn fill_random(&self, buffer: &mut [u8]) -> Result<(), CryptoError> {
        getrandom::getrandom(buffer).map_err(|_| CryptoError::OperationFailed)
    }

    fn xchacha20poly1305_seal(
        &self,
        key: &[u8],
        nonce: &[u8; crate::security::crypto::AEAD_NONCE_BYTES],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; AEAD_TAG_BYTES]), CryptoError> {
        if key.len() != AEAD_KEY_BYTES {
            return Err(CryptoError::InvalidInput);
        }
        let cipher =
            XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::InvalidInput)?;
        let mut buffer = plaintext.to_vec();
        let tag = cipher
            .encrypt_in_place_detached(XNonce::from_slice(nonce), aad, &mut buffer)
            .map_err(|_| CryptoError::OperationFailed)?;
        let mut tag_bytes = [0u8; AEAD_TAG_BYTES];
        tag_bytes.copy_from_slice(&tag);
        Ok((buffer, tag_bytes))
    }

    fn xchacha20poly1305_open(
        &self,
        key: &[u8],
        nonce: &[u8; crate::security::crypto::AEAD_NONCE_BYTES],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &[u8; AEAD_TAG_BYTES],
    ) -> Result<SecretBytes, CryptoError> {
        if key.len() != AEAD_KEY_BYTES {
            return Err(CryptoError::InvalidInput);
        }
        let cipher =
            XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::InvalidInput)?;
        let mut buffer = ciphertext.to_vec();
        cipher
            .decrypt_in_place_detached(
                XNonce::from_slice(nonce),
                aad,
                &mut buffer,
                Tag::from_slice(tag),
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?;
        Ok(SecretBytes::new(buffer))
    }

    fn argon2id_derive(
        &self,
        passphrase: &[u8],
        salt: &[u8],
        memory_kib: u32,
        passes: u32,
        parallelism: u32,
        output_len: usize,
    ) -> Result<SecretBytes, CryptoError> {
        if salt.len() != ARGON2ID_SALT_BYTES
            || !(ARGON2ID_MIN_MEMORY_KIB..=ARGON2ID_MAX_MEMORY_KIB).contains(&memory_kib)
            || !(ARGON2ID_MIN_PASSES..=ARGON2ID_MAX_PASSES).contains(&passes)
            || !(ARGON2ID_MIN_PARALLELISM..=ARGON2ID_MAX_PARALLELISM).contains(&parallelism)
            || output_len != crate::security::crypto::KEY_BYTES
        {
            return Err(CryptoError::InvalidInput);
        }
        let params = Params::new(memory_kib, passes, parallelism, Some(output_len))
            .map_err(|_| CryptoError::InvalidInput)?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut output = vec![0u8; output_len];
        let result = argon2.hash_password_into(passphrase, salt, &mut output);
        if let Ok(()) = result {
            Ok(SecretBytes::new(output))
        } else {
            use zeroize::Zeroize as _;
            output.zeroize();
            Err(CryptoError::OperationFailed)
        }
    }

    fn hkdf_sha256(
        &self,
        ikm: &[u8],
        salt: &[u8],
        info: &[u8],
        output_len: usize,
    ) -> Result<SecretBytes, CryptoError> {
        if output_len == 0 || output_len > HKDF_MAX_OUTPUT_BYTES {
            return Err(CryptoError::InvalidInput);
        }
        // RFC 5869: a missing salt becomes HashLen zero bytes. The legacy
        // formats always pass explicit salts; callers here pass exactly the
        // persisted salt bytes (or 32 zero bytes where the format specifies a
        // zero salt), so `Some(salt)` is the faithful transcription.
        let hkdf = Hkdf::<Sha256>::new(Some(salt), ikm);
        let mut output = vec![0u8; output_len];
        if let Ok(()) = hkdf.expand(info, &mut output) {
            Ok(SecretBytes::new(output))
        } else {
            use zeroize::Zeroize as _;
            output.zeroize();
            Err(CryptoError::InvalidInput)
        }
    }

    fn hmac_sha256(&self, key: &[u8], message: &[u8]) -> Result<[u8; 32], CryptoError> {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(key).map_err(|_| CryptoError::OperationFailed)?;
        mac.update(message);
        let bytes = mac.finalize().into_bytes();
        let mut output = [0u8; 32];
        output.copy_from_slice(&bytes);
        Ok(output)
    }

    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        let digest = Sha256::digest(data);
        let mut output = [0u8; 32];
        output.copy_from_slice(&digest);
        output
    }
}

#[cfg(test)]
mod tests {
    use super::{CryptoPrimitives, RustCryptoPrimitives};
    use crate::security::crypto::CryptoError;

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    #[test]
    fn xchacha20poly1305_matches_draft_rfc_vector() {
        // draft-irtf-cfrg-xchacha-03 A.3.1 AEAD test vector.
        let mut key = [0u8; 32];
        for (byte, value) in key.iter_mut().zip(0u8..) {
            *byte = value;
        }
        let nonce: [u8; 24] = [
            0, 0, 0, 9, 0, 0, 0, 0x4a, 0, 0, 0, 0, 0, 0, 0, 0, 0x31, 0x41, 0x59, 0x27, 0x53, 0x65,
            0x8e, 0x97,
        ];
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let plaintext =
            b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let crypto = RustCryptoPrimitives::new();
        let (ciphertext, tag) = crypto
            .xchacha20poly1305_seal(&key, &nonce, &aad, plaintext)
            .expect("seal");
        let expected_ciphertext = "bb63956ca292b7cd9b7a20ebfacf1bdbdc83f07138eff981e9064f1325fbb4f1a91aec6b332195eaa227a3efa54b3d06017d50920fcdaa97a8e39aa0dd84a11c13d5d00f62a3165460885e8cf2b092dd3f3496a645f05ea66980dcc17bce7f21439a9219110a246e5a9724b1b147c3c7d2c0f16564de27f15928d5bbd0f4a2d3065b";
        // The known vector is the concatenation ciphertext||tag.
        let mut combined = hex(&ciphertext);
        combined.push_str(&hex(&tag));
        assert_eq!(combined, expected_ciphertext);

        let opened = crypto
            .xchacha20poly1305_open(&key, &nonce, &aad, &ciphertext, &tag)
            .expect("open");
        assert_eq!(opened.expose_secret(), plaintext);
    }

    #[test]
    fn xchacha20poly1305_tamper_and_wrong_key_fail() {
        let crypto = RustCryptoPrimitives::new();
        let key = [7u8; 32];
        let nonce = [3u8; 24];
        let (ciphertext, tag) = crypto
            .xchacha20poly1305_seal(&key, &nonce, b"aad", b"plaintext")
            .expect("seal");
        let mut tampered = ciphertext.clone();
        tampered[0] ^= 1;
        assert_eq!(
            crypto
                .xchacha20poly1305_open(&key, &nonce, b"aad", &tampered, &tag)
                .unwrap_err(),
            CryptoError::AuthenticationFailed
        );
        let wrong_key = [8u8; 32];
        assert_eq!(
            crypto
                .xchacha20poly1305_open(&wrong_key, &nonce, b"aad", &ciphertext, &tag)
                .unwrap_err(),
            CryptoError::AuthenticationFailed
        );
        assert_eq!(
            crypto
                .xchacha20poly1305_open(&key, &nonce, b"other-aad", &ciphertext, &tag)
                .unwrap_err(),
            CryptoError::AuthenticationFailed
        );
    }

    #[test]
    fn argon2id_matches_node_reference_vector() {
        // Reference vector produced with Node.js `node:crypto` argon2id
        // (memory 65536 KiB, passes 3, parallelism 4, 16-byte salt, 32-byte
        // tag), the same primitive lineage as the legacy implementation.
        let passphrase = b"correct horse battery staple";
        let salt = hex_bytes("00112233445566778899aabbccddeeff");
        let crypto = RustCryptoPrimitives::new();
        let derived = crypto
            .argon2id_derive(passphrase, &salt, 65_536, 3, 4, 32)
            .expect("derive");
        assert_eq!(
            hex(derived.expose_secret()),
            "aeb08a81bdb9da07c32f8f9d2c87cfba3313c0fdc7468179e494c56680f0ae8d"
        );
    }

    #[test]
    fn argon2id_rejects_weakened_parameters() {
        let crypto = RustCryptoPrimitives::new();
        let salt = [0u8; 16];
        assert_eq!(
            crypto
                .argon2id_derive(b"passphrase-sixteen", &salt, 32_768, 3, 4, 32)
                .unwrap_err(),
            CryptoError::InvalidInput
        );
        assert_eq!(
            crypto
                .argon2id_derive(b"passphrase-sixteen", &salt, 65_536, 2, 4, 32)
                .unwrap_err(),
            CryptoError::InvalidInput
        );
        assert_eq!(
            crypto
                .argon2id_derive(b"passphrase-sixteen", &salt, 65_536, 3, 2, 32)
                .unwrap_err(),
            CryptoError::InvalidInput
        );
    }

    #[test]
    fn hkdf_sha256_matches_node_reference_vector() {
        // Node.js hkdfSync('sha256', ikm, salt, info, 32) reference output.
        let crypto = RustCryptoPrimitives::new();
        let derived = crypto
            .hkdf_sha256(b"input key material", b"salt", b"info", 32)
            .expect("hkdf");
        assert_eq!(
            hex(derived.expose_secret()),
            "f1840c1f388c8fc7a9137c561360962da050de51672f0d7c9fee3ff15c251fec"
        );
    }

    #[test]
    fn hmac_and_sha256_match_reference_values() {
        let crypto = RustCryptoPrimitives::new();
        assert_eq!(
            hex(&crypto.sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mac = crypto.hmac_sha256(b"key", b"message").expect("hmac");
        assert_eq!(
            hex(&mac),
            "6e9ef29b75fffc5b7abae527d58fdadb2fe42e7219011976917343065f58ed4a"
        );
    }

    #[test]
    fn random_bytes_are_os_backed_and_unique() {
        let crypto = RustCryptoPrimitives::new();
        let first = crypto.random_bytes(32).expect("random");
        let second = crypto.random_bytes(32).expect("random");
        assert_ne!(first.expose_secret(), second.expose_secret());
        assert_eq!(first.len(), 32);
    }

    fn hex_bytes(value: &str) -> Vec<u8> {
        (0..value.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&value[index..index + 2], 16).expect("hex"))
            .collect()
    }
}
