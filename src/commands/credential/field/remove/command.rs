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
    let key = matches
        .get_one::<String>("key")
        .map(String::as_str)
        .unwrap_or_default();
    let reference = crate::modules::credential::service::CredentialReference::Name(name.to_owned());
    crate::commands::support::credential_ops::run_field_remove(
        matches, invocation, context, reference, key,
    )
}
