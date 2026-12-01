//! Application lifecycle state.
//!
//! Phase 1 lifecycles are invocation-scoped values. There is no global mutable
//! application singleton; replacing state means constructing a new context or
//! a new immutable lifecycle snapshot.

use crate::core::types::time::Timestamp;

/// Coarse application lifecycle phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LifecyclePhase {
    /// Composition is in progress and no service may execute yet.
    Constructing,
    /// Composition completed and the invocation may dispatch one command.
    Ready,
    /// The invocation is draining and no new sensitive operation may start.
    Draining,
    /// The invocation is closed.
    Closed,
}

impl LifecyclePhase {
    /// Whether feature services may start in this phase.
    #[must_use]
    pub fn permits_feature_start(self) -> bool {
        matches!(self, Self::Ready)
    }
}

/// Immutable lifecycle snapshot for one invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleContext {
    phase: LifecyclePhase,
    entered_at: Timestamp,
}

impl LifecycleContext {
    /// Creates a lifecycle snapshot at a timestamp.
    #[must_use]
    pub fn new(phase: LifecyclePhase, entered_at: Timestamp) -> Self {
        Self { phase, entered_at }
    }

    /// Current lifecycle phase.
    #[must_use]
    pub fn phase(self) -> LifecyclePhase {
        self.phase
    }

    /// Time at which this lifecycle phase was entered.
    #[must_use]
    pub fn entered_at(self) -> Timestamp {
        self.entered_at
    }
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use super::{LifecycleContext, LifecyclePhase};
    use crate::core::types::time::Timestamp;

    #[test]
    fn only_ready_starts_features() {
        let lifecycle = LifecycleContext::new(LifecyclePhase::Ready, Timestamp::new(UNIX_EPOCH));
        assert!(lifecycle.phase().permits_feature_start());
        assert!(!LifecyclePhase::Draining.permits_feature_start());
    }
}
