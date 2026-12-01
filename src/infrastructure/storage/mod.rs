//! Zero-knowledge storage port contracts.
//!
//! Storage sees only authenticated envelopes and non-secret routing metadata.
//! MongoDB and local files are storage infrastructure; neither can decrypt
//! vault records by construction.

use crate::core::types::ids::{DatabaseId, VaultId};
use crate::infrastructure::InfrastructureError;
use crate::infrastructure::crypto::SealedEnvelope;

/// Storage backend selected by non-secret routing configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StorageBackend {
    /// Protected local file container.
    File,
    /// Zero-knowledge MongoDB document store.
    MongoDb,
}

/// Non-secret storage locator. Connection strings are excluded because they
/// may carry credentials and must arrive through approved secret channels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageLocator {
    backend: StorageBackend,
    database: Option<DatabaseId>,
    vault: Option<VaultId>,
}

impl StorageLocator {
    /// Creates a non-secret storage locator.
    #[must_use]
    pub fn new(
        backend: StorageBackend,
        database: Option<DatabaseId>,
        vault: Option<VaultId>,
    ) -> Self {
        Self {
            backend,
            database,
            vault,
        }
    }

    /// Backend class.
    #[must_use]
    pub fn backend(&self) -> StorageBackend {
        self.backend
    }

    /// Database identifier when present.
    #[must_use]
    pub fn database(&self) -> Option<&DatabaseId> {
        self.database.as_ref()
    }

    /// Vault identifier when present.
    #[must_use]
    pub fn vault(&self) -> Option<&VaultId> {
        self.vault.as_ref()
    }
}

/// Zero-knowledge envelope storage boundary.
pub trait EnvelopeStore: Send + Sync {
    /// Reads one envelope by non-secret object key.
    ///
    /// # Errors
    /// Returns an infrastructure error when storage cannot be read.
    fn read_envelope(
        &self,
        locator: &StorageLocator,
        object_key: &str,
    ) -> Result<Option<SealedEnvelope>, InfrastructureError>;

    /// Atomically writes one envelope when its expected revision matches.
    ///
    /// # Errors
    /// Returns an infrastructure error when the compare-and-write operation fails.
    fn compare_and_write_envelope(
        &self,
        locator: &StorageLocator,
        object_key: &str,
        expected_revision: Option<u64>,
        envelope: &SealedEnvelope,
    ) -> Result<u64, InfrastructureError>;
}
