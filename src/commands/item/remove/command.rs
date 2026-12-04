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
    let title = matches
        .get_one::<String>("title")
        .map(String::as_str)
        .unwrap_or_default()
        .to_owned();
    crate::commands::support::credential_ops::run_remove(
        matches, invocation, context, reference, &title,
    )
}
