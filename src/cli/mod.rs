//! Centralized CLI entry point.
//!
//! This module owns process arguments, clap parse errors, typed dispatch, and
//! final exit-code mapping. Command folders own leaf argument shapes and thin
//! execution adapters; they never parse process argv independently.

mod dispatcher;
mod exit_codes;
mod global_args;
mod parser;

use std::ffi::OsString;
use std::io::{IsTerminal, Write};

use crate::commands::root_command;
use crate::core::context::AppContext;
use crate::core::errors::{AppError, EXIT_USAGE_ERROR};
use crate::core::types::CommandPath;
use crate::presentation::terminal::sanitize_control_text;

use dispatcher::{dispatch, json_requested, render_error};
use exit_codes::process_exit;
use global_args::ProcessArgs;
use parser::parse;

/// Runs the centralized CLI using explicitly supplied process arguments.
pub fn run(
    argv: impl IntoIterator<Item = OsString>,
    context: &AppContext,
) -> std::process::ExitCode {
    let process_args = ProcessArgs::new(argv);
    if process_args.is_bare() {
        return bare_invocation(context);
    }

    match parse(process_args.argv()) {
        Ok(parsed) => {
            let json = json_requested(&parsed);
            match dispatch(&parsed, context) {
                Ok(code) => process_exit(code),
                Err(error) => {
                    render_error(&error, json);
                    process_exit(error.exit_code())
                }
            }
        }
        Err(error) => render_parse_error(&error),
    }
}

fn bare_invocation(context: &AppContext) -> std::process::ExitCode {
    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        // Bare interactive invocations enter the interactive/TUI workflow. The
        // workflow is registered but not yet migrated, so fail honestly.
        let error = AppError::unimplemented_command(&CommandPath::from_segments(["tui"]));
        let _ = context;
        render_error(&error, false);
        return process_exit(error.exit_code());
    }
    let mut stdout = std::io::stdout().lock();
    let help = root_command().render_help().to_string();
    let _ = write!(stdout, "{help}");
    process_exit(0)
}

fn render_parse_error(error: &clap::Error) -> std::process::ExitCode {
    let text = sanitize_control_text(&error.to_string());
    if error.use_stderr() {
        let mut stderr = std::io::stderr().lock();
        let _ = write!(stderr, "{text}");
        if !text.ends_with('\n') {
            let _ = writeln!(stderr);
        }
        process_exit(EXIT_USAGE_ERROR)
    } else {
        let mut stdout = std::io::stdout().lock();
        let _ = write!(stdout, "{text}");
        if !text.ends_with('\n') {
            let _ = writeln!(stdout);
        }
        process_exit(0)
    }
}
