//! Execution adapter for `kavrix item history restore`.

use clap::ArgMatches;

use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome, FeatureArea};
use crate::core::errors::AppError;

pub(crate) fn execute(
    _matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    crate::commands::support::delegate(FeatureArea::Credential, invocation, context)
}
