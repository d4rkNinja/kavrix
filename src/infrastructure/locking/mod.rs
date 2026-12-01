//! Mutual-exclusion and lock lifecycle contracts.
//!
//! Storage mutation requires an atomic lock that fails closed on contention,
//! corruption, stale-owner ambiguity, or unsafe permissions. This module only
//! defines the port vocabulary.

use std::time::Duration;

use crate::infrastructure::InfrastructureError;
use crate::shared::paths::ProtectedPathBuf;

/// Non-secret lock acquisition policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockPolicy {
    maximum_age: Duration,
    wait_timeout: Duration,
}

impl LockPolicy {
    /// Creates explicit lock timing policy.
    #[must_use]
    pub fn new(maximum_age: Duration, wait_timeout: Duration) -> Self {
        Self {
            maximum_age,
            wait_timeout,
        }
    }

    /// Age after which ownership must be revalidated rather than trusted.
    #[must_use]
    pub fn maximum_age(self) -> Duration {
        self.maximum_age
    }

    /// Maximum time to wait for contention to clear.
    #[must_use]
    pub fn wait_timeout(self) -> Duration {
        self.wait_timeout
    }
}

/// Opaque lock guard. Dropping a guard releases exactly the acquired lock.
pub trait LockGuard: Send {
    /// Stable non-secret lock identifier for diagnostics.
    fn lock_id(&self) -> &str;
}

/// Protected lock acquisition boundary.
pub trait LockingPort: Send + Sync {
    /// Concrete guard type returned by the adapter.
    type Guard: LockGuard;

    /// Acquires a lock or returns a typed failure. Implementations must not
    /// delete another process's lock merely because it exists.
    ///
    /// # Errors
    /// Returns an infrastructure error when the lock cannot be acquired safely.
    fn acquire(
        &self,
        path: &ProtectedPathBuf,
        policy: LockPolicy,
    ) -> Result<Self::Guard, InfrastructureError>;
}
