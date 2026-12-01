//! Typed command dispatch and process-facing outcome rendering.

use std::io::Write;

use crate::commands::execute_route;
use crate::core::context::AppContext;
use crate::core::contracts::CommandInvocation;
use crate::core::errors::AppError;
use crate::core::types::{ArgumentPresence, CommandPath};
use crate::presentation::terminal::sanitize_control_text;

use super::parser::ParsedInvocation;

/// Dispatches one parsed invocation through the typed route registry.
pub(crate) fn dispatch(parsed: &ParsedInvocation, context: &AppContext) -> Result<u8, AppError> {
    let path = CommandPath::from_segments(parsed.path().iter().cloned());
    let mut presence = ArgumentPresence::default();
    for id in parsed.matches().ids() {
        presence.insert(id.as_str());
    }
    let invocation = CommandInvocation::new(path, presence, json_requested(parsed));
    let outcome = execute_route(parsed.route(), parsed.matches(), &invocation, context)?;
    if let Some(stdout) = outcome.stdout() {
        let mut handle = std::io::stdout().lock();
        let _ = write!(handle, "{stdout}");
        if !stdout.ends_with('\n') {
            let _ = writeln!(handle);
        }
    }
    Ok(outcome.exit_code())
}

/// Renders an application error without exposing secrets or terminal controls.
pub(crate) fn render_error(error: &AppError, json: bool) {
    if json {
        if let Ok(serialized) = serde_json::to_string(&error.envelope()) {
            let mut stdout = std::io::stdout().lock();
            let _ = writeln!(stdout, "{serialized}");
        } else {
            let mut stderr = std::io::stderr().lock();
            let _ = writeln!(stderr, "error: failed to serialize error envelope");
        }
    } else {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(
            stderr,
            "error: {}",
            sanitize_control_text(error.message()).replace('\n', " ")
        );
    }
}

/// Whether the leaf command requested machine-readable output.
pub(crate) fn json_requested(parsed: &ParsedInvocation) -> bool {
    parsed.matches().ids().any(|id| id.as_str() == "json") && parsed.matches().get_flag("json")
}
