//! Cryptographic port contracts.
//!
//! No primitives are invented or implemented here. Future adapters must use
//! reviewed cryptographic libraries and versioned authenticated envelopes.

use crate::infrastructure::InfrastructureError;
use crate::security::secrets::SecretBytes;

/// Versioned authenticated envelope format identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EnvelopeFormat {
    /// Reserved for the first migrated authenticated database/key envelope.
    Version1,
}

/// Non-secret additional authenticated data bound into an envelope.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthenticatedData(Vec<u8>);

impl AuthenticatedData {
    /// Creates non-secret AAD. Callers must not place key material or secret
    /// payload bytes in this value.
    #[must_use]
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// Returns non-secret authenticated data.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Ciphertext envelope bytes plus their format version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEnvelope {
    format: EnvelopeFormat,
    bytes: Vec<u8>,
}

impl SealedEnvelope {
    /// Creates immutable envelope bytes.
    #[must_use]
    pub fn new(format: EnvelopeFormat, bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            format,
            bytes: bytes.into(),
        }
    }

    /// Envelope format.
    #[must_use]
    pub fn format(&self) -> EnvelopeFormat {
        self.format
    }

    /// Authenticated ciphertext bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Misuse-resistant authenticated encryption boundary.
pub trait EnvelopeCipher: Send + Sync {
    /// Authenticates and encrypts secret plaintext into a versioned envelope.
    ///
    /// # Errors
    /// Returns an infrastructure error when authenticated sealing fails.
    fn seal(
        &self,
        plaintext: &SecretBytes,
        aad: &AuthenticatedData,
    ) -> Result<SealedEnvelope, InfrastructureError>;

    /// Verifies and decrypts one envelope. Implementations must fail closed
    /// on version mismatch, malformed input, AAD mismatch, or authentication
    /// failure.
    ///
    /// # Errors
    /// Returns an infrastructure error when authentication or opening fails.
    fn open(
        &self,
        envelope: &SealedEnvelope,
        aad: &AuthenticatedData,
    ) -> Result<SecretBytes, InfrastructureError>;
}
