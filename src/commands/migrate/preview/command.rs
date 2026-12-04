//! Execution adapter for `kavrix migrate preview`.

use clap::ArgMatches;

use crate::commands::support::credential::{explicit, unlock};
use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::AppError;
use crate::modules::migration::MigrationService;

pub(crate) fn execute(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let (credentials, _frames) = unlock(matches, context, 0)?;
    let preview = MigrationService::new(credentials)
        .preview(explicit(matches, "vault").as_deref())
        .map_err(crate::commands::migrate::migration_error)?;
    crate::commands::migrate::render_preview(matches, invocation, &preview)
}
