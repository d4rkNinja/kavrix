//! Execution adapter.

use clap::ArgMatches;

use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::AppError;

pub(crate) fn execute(
    matches: &ArgMatches,
    _invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    crate::commands::support::credential_ops::run_template_unsupported(
        matches,
        context,
        "duplicate",
    )
}
