//! Transfer feature service boundary.

use crate::core::context::AppContext;
use crate::core::contracts::{
    CommandInvocation, CommandOutcome, DeferredFeatureService, FeatureArea, FeatureService,
};
use crate::core::errors::AppError;

/// Reusable transfer feature service.
///
/// Phase 1 wires the fail-closed deferred boundary while repository,
/// validation, and infrastructure adapters are migrated. The struct is the
/// stable composition point used by CLI, future TUI, and other interfaces; it
/// does not duplicate command-specific logic.
pub(crate) struct TransferService {
    deferred: DeferredFeatureService,
}

impl TransferService {
    /// Constructs the feature service boundary.
    pub(crate) fn new() -> Self {
        Self {
            deferred: DeferredFeatureService::new(FeatureArea::Transfer),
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

impl Default for TransferService {
    fn default() -> Self {
        Self::new()
    }
}

impl FeatureService for TransferService {
    fn execute(
        &self,
        invocation: &CommandInvocation,
        context: &AppContext,
    ) -> Result<CommandOutcome, AppError> {
        self.execute_operation(invocation, context)
    }
}
