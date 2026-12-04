//! Owned onboarding application service assembled by the composition root.

use std::sync::Arc;

use crate::modules::database::store::DatabaseStoreFactoryPort;
use crate::modules::onboarding::service::OnboardingEngine;
use crate::security::crypto::CryptoPrimitives;
use crate::security::protection::{LockPort, ProtectedFileSystemPort};

/// Shared onboarding service consumed by CLI, desktop, and future interfaces.
///
/// The service owns only trait objects supplied by `bootstrap`; it never
/// constructs concrete cryptography, filesystem, locking, or storage drivers
/// itself. Each operation creates a short-lived engine view borrowing these
/// immutable ports, keeping the public service cheap to clone/share.
pub struct OnboardingService {
    crypto: Arc<dyn CryptoPrimitives>,
    fs: Arc<dyn ProtectedFileSystemPort>,
    locking: Arc<dyn LockPort>,
    stores: Arc<dyn DatabaseStoreFactoryPort>,
    clock: Arc<dyn crate::core::types::time::Clock>,
}

impl OnboardingService {
    /// Constructs the service from explicitly composed inward ports.
    #[must_use]
    pub fn new(
        crypto: Arc<dyn CryptoPrimitives>,
        fs: Arc<dyn ProtectedFileSystemPort>,
        locking: Arc<dyn LockPort>,
        stores: Arc<dyn DatabaseStoreFactoryPort>,
        clock: Arc<dyn crate::core::types::time::Clock>,
    ) -> Self {
        Self {
            crypto,
            fs,
            locking,
            stores,
            clock,
        }
    }

    /// Creates the operation engine view for one call or a sequence of related
    /// calls. The returned engine borrows only immutable trait objects owned by
    /// this service.
    #[must_use]
    pub fn engine(&self) -> OnboardingEngine<'_> {
        OnboardingEngine {
            crypto: self.crypto.as_ref(),
            fs: self.fs.as_ref(),
            locking: self.locking.as_ref(),
            stores: self.stores.as_ref(),
            clock: self.clock.as_ref(),
        }
    }
}
