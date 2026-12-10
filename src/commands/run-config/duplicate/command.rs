//! Execution adapter for `kavrix run-config duplicate`.

use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::AppError;
use clap::ArgMatches;

pub(crate) fn execute(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    crate::commands::support::project_ops::run_run_config_duplicate(matches, invocation, context)
}
