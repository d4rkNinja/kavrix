//! Infrastructure ports.
//!
//! These modules define capability boundaries only. Phase 1 intentionally has
//! no cryptographic, storage, keychain, IPC, locking, or child-process
//! implementation. Ports are written so future adapters can be integrated
//! without letting platform details leak into feature services.

use thiserror::Error;

pub mod clipboard;
pub mod crypto;
pub mod filesystem;
pub mod ipc;
pub mod keychain;
pub mod locking;
pub mod platform;
pub mod process;
pub mod storage;

#[cfg(test)]
mod credential_integration_test;
mod database_format_tests;
#[cfg(test)]
mod key_lifecycle_test;
#[cfg(test)]
mod legacy_format_fixture_tests;
#[cfg(test)]
mod migration_integration_test;
#[cfg(test)]
mod onboarding_integration_test;
#[cfg(test)]
mod security_key_adversarial_test;

/// Fail-closed infrastructure error boundary.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message}")]
pub struct InfrastructureError {
    message: String,
}

impl InfrastructureError {
    /// Creates an operator-safe infrastructure error.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    /// Operator-safe error text. Implementations must not include secrets,
    /// decrypted bytes, key material, or full connection credentials.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}
