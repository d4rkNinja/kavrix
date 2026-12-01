//! Execution adapter for `kavrix backup restore-firewall`.

use clap::ArgMatches;

use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome, FeatureArea};
use crate::core::errors::AppError;

pub(crate) fn execute(
    _matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    crate::commands::support::delegate(FeatureArea::Backup, invocation, context)
}
