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
        .unwrap_or_default()
        .to_owned();
    let new_name = matches
        .get_one::<String>("new_name")
        .map(String::as_str)
        .unwrap_or_default()
        .to_owned();
    let reference = crate::modules::credential::service::CredentialReference::Name(name);
    crate::commands::support::credential_ops::run_rename(
        matches, invocation, context, reference, &new_name,
    )
}
