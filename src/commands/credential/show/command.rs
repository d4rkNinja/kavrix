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
    let name = matches
        .get_one::<String>("name")
        .map(String::as_str)
        .unwrap_or_default();
    let id = matches.get_one::<String>("id").cloned();
    if name.is_empty() && id.is_none() {
        return Err(AppError::usage("a credential name or --id is required"));
    }
    let reference = crate::commands::support::credential::name_reference(name, id);
    crate::commands::support::credential_ops::run_show(matches, invocation, context, &reference)
}
