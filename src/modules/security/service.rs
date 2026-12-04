//! Shared read-only security inspection service.
//!
//! This service never exposes keys, passphrases, plaintext credentials, or a
//! synthetic security score. Active verification delegates to the centralized
//! key lifecycle service, which in turn uses the shared database and
//! cryptographic engines.

use std::sync::Arc;

use crate::modules::key::{KeyContextRequest, KeyError, KeyService, KeyStatus, KeyVerification};
use crate::security::crypto::{
    AEAD_NONCE_BYTES, AEAD_TAG_BYTES, ARGON2ID_MAX_MEMORY_KIB, ARGON2ID_MAX_PARALLELISM,
    ARGON2ID_MAX_PASSES, ARGON2ID_MIN_MEMORY_KIB, ARGON2ID_MIN_PARALLELISM, ARGON2ID_MIN_PASSES,
    ARGON2ID_SALT_BYTES, HKDF_SALT_BYTES, KEY_BYTES, MAX_ENVELOPE_CIPHERTEXT_BYTES,
};
use crate::security::secrets::SecretString;

/// Static, non-secret cryptographic suite information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CryptoInformation {
    pub authenticated_encryption: &'static str,
    pub key_derivation: &'static str,
    pub purpose_derivation: &'static str,
    pub revision_authentication: &'static str,
    pub integrity_digest: &'static str,
    pub randomness: &'static str,
    pub key_bytes: usize,
    pub nonce_bytes: usize,
    pub authentication_tag_bytes: usize,
    pub argon2id_salt_bytes: usize,
    pub hkdf_salt_bytes: usize,
    pub argon2id_memory_kib_range: (u32, u32),
    pub argon2id_passes_range: (u32, u32),
    pub argon2id_parallelism_range: (u32, u32),
    pub maximum_envelope_ciphertext_bytes: usize,
    pub database_envelope_format: &'static str,
    pub owner_key_file_versions: [u32; 2],
    pub revision_anchor_format_version: u32,
}

/// Combined static cryptographic information and structural key status.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SecurityStatus {
    pub crypto: CryptoInformation,
    pub key: KeyStatus,
    pub integrity_verification: &'static str,
    pub warnings: Vec<String>,
}

/// Detailed inspection. `verified` remains false unless an explicit
/// authenticated verification operation has completed in the same invocation;
/// inspection itself is intentionally read-only and unauthenticated.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct SecurityInspection {
    pub status: SecurityStatus,
    pub vault_isolation: &'static str,
    pub key_hierarchy: &'static str,
    pub inspection_authenticated: bool,
}

/// Active authenticated security verification result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SecurityVerification {
    pub key: KeyVerification,
    pub revision_anchor_verified: bool,
    pub catalog_verified: bool,
    pub vaults_verified: bool,
    pub result: &'static str,
}

/// Shared security application service.
pub(crate) struct SecurityService {
    keys: Arc<KeyService>,
}

impl std::fmt::Debug for SecurityService {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("SecurityService(<composed>)")
    }
}

impl SecurityService {
    pub(crate) fn new(keys: Arc<KeyService>) -> Self {
        Self { keys }
    }

    /// Static reviewed cryptographic defaults. These values are informational
    /// constants, not user-configurable cryptographic knobs.
    #[allow(clippy::unused_self)]
    pub(crate) fn crypto_information(&self) -> CryptoInformation {
        CryptoInformation {
            authenticated_encryption: "xchacha20-poly1305-ietf",
            key_derivation: "argon2id",
            purpose_derivation: "hkdf-sha256",
            revision_authentication: "hmac-sha256",
            integrity_digest: "sha256",
            randomness: "operating-system-csprng",
            key_bytes: KEY_BYTES,
            nonce_bytes: AEAD_NONCE_BYTES,
            authentication_tag_bytes: AEAD_TAG_BYTES,
            argon2id_salt_bytes: ARGON2ID_SALT_BYTES,
            hkdf_salt_bytes: HKDF_SALT_BYTES,
            argon2id_memory_kib_range: (ARGON2ID_MIN_MEMORY_KIB, ARGON2ID_MAX_MEMORY_KIB),
            argon2id_passes_range: (ARGON2ID_MIN_PASSES, ARGON2ID_MAX_PASSES),
            argon2id_parallelism_range: (ARGON2ID_MIN_PARALLELISM, ARGON2ID_MAX_PARALLELISM),
            maximum_envelope_ciphertext_bytes: MAX_ENVELOPE_CIPHERTEXT_BYTES,
            database_envelope_format: "kavrix-database-envelope-v1",
            owner_key_file_versions: [1, 2],
            revision_anchor_format_version: 1,
        }
    }

    /// Read-only security status. File existence is not reported as key or
    /// database verification.
    pub(crate) fn status(&self, request: &KeyContextRequest) -> Result<SecurityStatus, KeyError> {
        let key = self.keys.status(request)?;
        let mut warnings = key.warnings.clone();
        warnings.push(
            "cryptographic verification has not been performed by this read-only status operation"
                .to_owned(),
        );
        Ok(SecurityStatus {
            crypto: self.crypto_information(),
            key,
            integrity_verification: "not-run",
            warnings,
        })
    }

    /// Read-only detailed cryptographic and protection inspection.
    pub(crate) fn inspect(
        &self,
        request: &KeyContextRequest,
    ) -> Result<SecurityInspection, KeyError> {
        Ok(SecurityInspection {
            status: self.status(request)?,
            vault_isolation: "vault root keys are independently generated and wrapped under the database root key",
            key_hierarchy: "master-passphrase-protected owner key unwraps the database root key; purpose-specific wrapping protects catalog and vault roots",
            inspection_authenticated: false,
        })
    }

    /// Performs full key-file, binding, database access, catalog, vault, and
    /// revision-anchor verification. This is the active counterpart to
    /// read-only inspection and requires the owner key passphrase.
    pub(crate) fn verify_integrity(
        &self,
        request: &KeyContextRequest,
        passphrase: &SecretString,
    ) -> Result<SecurityVerification, KeyError> {
        let key = self.keys.verify(request, passphrase)?;
        Ok(SecurityVerification {
            revision_anchor_verified: key.anchor_verified,
            catalog_verified: key.catalog_verified,
            vaults_verified: key.vaults_verified,
            result: "verified",
            key,
        })
    }
}

impl crate::core::contracts::FeatureService for SecurityService {
    /// Security operations are secret-bearing or typed-inspection operations;
    /// interface adapters use the narrow typed methods rather than the generic
    /// secret-free command boundary.
    fn execute(
        &self,
        invocation: &crate::core::contracts::CommandInvocation,
        _context: &crate::core::context::AppContext,
    ) -> Result<crate::core::contracts::CommandOutcome, crate::core::errors::AppError> {
        Err(crate::core::errors::AppError::unimplemented_command(
            invocation.path(),
        ))
    }
}
