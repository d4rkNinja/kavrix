//! Execution adapter.

use clap::ArgMatches;

use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::AppError;

pub(crate) fn execute(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let reference = crate::commands::support::credential::structured_reference(matches)?;
    crate::commands::support::credential_ops::run_field_list(
        matches, invocation, context, &reference,
    )
}
