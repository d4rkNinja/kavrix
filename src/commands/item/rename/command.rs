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
    let from = matches
        .get_one::<String>("from")
        .map(String::as_str)
        .unwrap_or_default()
        .to_owned();
    let to = matches
        .get_one::<String>("to")
        .map(String::as_str)
        .unwrap_or_default()
        .to_owned();
    let context_name = matches
        .get_one::<String>("context")
        .cloned()
        .unwrap_or_default();
    let service_name = matches
        .get_one::<String>("service")
        .cloned()
        .unwrap_or_default();
    let reference = crate::modules::credential::service::CredentialReference::Structured {
        context: context_name,
        service: service_name,
        item: from,
    };
    crate::commands::support::credential_ops::run_rename(
        matches, invocation, context, reference, &to,
    )
}
