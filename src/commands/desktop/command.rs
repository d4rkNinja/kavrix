//! Execution adapter for `kavrix desktop`.

use clap::ArgMatches;

use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::AppError;

pub(crate) fn execute(
    _matches: &ArgMatches,
    _invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    if !context.lifecycle().phase().permits_feature_start() {
        return Err(AppError::unclassified(
            "Application lifecycle does not permit starting the desktop application.",
        ));
    }
    context.services().desktop_launcher()?.launch()?;
    Ok(CommandOutcome::silent())
}
