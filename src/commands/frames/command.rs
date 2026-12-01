//! Execution adapter for `kavrix frames`.

use clap::ArgMatches;

use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::AppError;
use crate::presentation::terminal::sanitize_control_text;

use super::output::{render_all, render_one};

pub(crate) fn execute(
    matches: &ArgMatches,
    _invocation: &CommandInvocation,
    _context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let requested = matches
        .get_many::<String>("command")
        .map(|values| values.map(String::as_str).collect::<Vec<_>>().join(" "))
        .unwrap_or_default();
    if requested.is_empty() {
        return Ok(CommandOutcome::with_stdout(render_all()));
    }
    if let Some(rendered) = render_one(&requested) {
        return Ok(CommandOutcome::with_stdout(rendered));
    }
    Err(AppError::usage(format!(
        "No stdin frame contract is documented for '{}'. Run `kavrix frames` for every command.",
        sanitize_control_text(&requested)
    )))
}
