//! Native keychain port contracts.
//!
//! The keychain may store only sealed session unlock material. Portable keys,
//! passphrases, root keys, recovery keys, and credential plaintext must never
//! be placed here directly.

use crate::core::types::ids::ProfileId;
use crate::infrastructure::InfrastructureError;
use crate::infrastructure::crypto::SealedEnvelope;

/// Non-secret keychain item reference.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeychainReference {
    service: String,
    account: String,
}

impl KeychainReference {
    /// Creates a reference from non-secret labels.
    #[must_use]
    pub fn new(service: impl Into<String>, account: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            account: account.into(),
        }
    }

    /// Keychain service label.
    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }

    /// Keychain account label.
    #[must_use]
    pub fn account(&self) -> &str {
        &self.account
    }

    /// Canonical session reference for one non-secret profile id.
    #[must_use]
    pub fn session_for_profile(profile: &ProfileId) -> Self {
        Self::new("kavrix-session", profile.as_str())
    }
}

/// Native OS credential-store boundary.
pub trait KeychainPort: Send + Sync {
    /// Stores a sealed envelope, replacing only the exact referenced item.
    ///
    /// # Errors
    /// Returns an infrastructure error when the platform keychain store fails.
    fn store_sealed(
        &self,
        reference: &KeychainReference,
        envelope: &SealedEnvelope,
    ) -> Result<(), InfrastructureError>;

    /// Reads a sealed envelope without decrypting it.
    ///
    /// # Errors
    /// Returns an infrastructure error when the platform keychain read fails.
    fn read_sealed(
        &self,
        reference: &KeychainReference,
    ) -> Result<Option<SealedEnvelope>, InfrastructureError>;

    /// Deletes the exact referenced item.
    ///
    /// # Errors
    /// Returns an infrastructure error when deletion fails.
    fn delete(&self, reference: &KeychainReference) -> Result<(), InfrastructureError>;
}
