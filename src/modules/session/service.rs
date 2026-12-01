//! Session feature service boundary.

use crate::core::context::AppContext;
use crate::core::contracts::{
    CommandInvocation, CommandOutcome, DeferredFeatureService, FeatureArea, FeatureService,
};
use crate::core::errors::AppError;

/// Reusable session feature service.
///
/// Phase 1 wires the fail-closed deferred boundary while repository,
/// validation, and infrastructure adapters are migrated. The struct is the
/// stable composition point used by CLI, future TUI, and other interfaces; it
/// does not duplicate command-specific logic.
pub(crate) struct SessionService {
    deferred: DeferredFeatureService,
}

impl SessionService {
    /// Constructs the feature service boundary.
    pub(crate) fn new() -> Self {
        Self {
            deferred: DeferredFeatureService::new(FeatureArea::Session),
        }
    }

    /// Executes one authorized feature operation.
    pub(crate) fn execute_operation(
        &self,
        invocation: &CommandInvocation,
        context: &AppContext,
    ) -> Result<CommandOutcome, AppError> {
        self.deferred.execute(invocation, context)
    }
}

impl Default for SessionService {
    fn default() -> Self {
        Self::new()
    }
}

impl FeatureService for SessionService {
    fn execute(
        &self,
        invocation: &CommandInvocation,
        context: &AppContext,
    ) -> Result<CommandOutcome, AppError> {
        self.execute_operation(invocation, context)
    }
}
