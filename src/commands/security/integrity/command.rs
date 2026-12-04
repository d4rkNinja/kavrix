//! Execution adapter for `kavrix security integrity`.

use clap::ArgMatches;

use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::AppError;

pub(crate) fn execute(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    crate::commands::support::security_ops::verify(matches, invocation, context)
}
