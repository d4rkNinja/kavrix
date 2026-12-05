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
use crate::presentation::terminal::sanitize_control_text;

use dispatcher::{dispatch, json_requested, render_error};
use exit_codes::process_exit;
use global_args::ProcessArgs;
use parser::{ParsedInvocation, parse};

/// Runs the centralized CLI using an already-composed application context.
pub fn run(
    argv: impl IntoIterator<Item = OsString>,
    context: &AppContext,
) -> std::process::ExitCode {
    run_lazy(argv, || context.clone())
}

/// Runs the centralized CLI, composing the application context only when a
/// command actually needs it.
///
/// Help, version, parse errors, and the non-interactive bare invocation are
/// answered directly from the clap command tree. They never construct
/// services, open storage, or touch cryptographic state.
pub fn run_lazy(
    argv: impl IntoIterator<Item = OsString>,
    bootstrap: impl FnOnce() -> AppContext,
) -> std::process::ExitCode {
    let process_args = ProcessArgs::new(argv);
    if process_args.is_bare() {
        return bare_invocation(bootstrap);
    }

    let json_intent = process_args
        .argv()
        .iter()
        .any(|argument| argument == "--json");
    match parse(process_args.argv()) {
        Ok(parsed) => dispatch_with_bootstrap(&parsed, bootstrap),
        Err(error) => render_parse_error(&error, json_intent),
    }
}

fn bare_invocation(bootstrap: impl FnOnce() -> AppContext) -> std::process::ExitCode {
    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        // Bare interactive invocations enter the interactive TUI default, the
        // same route as explicit `kavrix tui`, so no interaction logic is
        // duplicated here. Legacy additionally routed never-onboarded machines
        // into the init onboarding wizard; detecting that state requires the
        // profile-registry service boundary and is not yet exposed to adapters,
        // so a fresh machine currently fails closed through the TUI unlock
        // error instead of entering onboarding.
        let tui_argv = [OsString::from("kavrix"), OsString::from("tui")];
        return match parse(&tui_argv) {
            Ok(parsed) => dispatch_with_bootstrap(&parsed, bootstrap),
            Err(error) => render_parse_error(&error, false),
        };
    }
    let mut stdout = std::io::stdout().lock();
    let help = root_command().render_help().to_string();
    let _ = write!(stdout, "{help}");
    process_exit(0)
}

fn dispatch_with_bootstrap(
    parsed: &ParsedInvocation,
    bootstrap: impl FnOnce() -> AppContext,
) -> std::process::ExitCode {
    let context = bootstrap();
    let json = json_requested(parsed);
    match dispatch(parsed, &context) {
        Ok(code) => process_exit(code),
        Err(error) => {
            render_error(&error, json);
            process_exit(error.exit_code())
        }
    }
}

fn render_parse_error(error: &clap::Error, json_intent: bool) -> std::process::ExitCode {
    let text = sanitize_control_text(&error.to_string());
    if json_intent && error.use_stderr() {
        let error = AppError::usage(error.to_string());
        render_error(&error, true);
        return process_exit(error.exit_code());
    }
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

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::ffi::OsString;

    use super::run_lazy;
    use crate::core::context::AppContext;

    fn argv(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    #[test]
    fn help_version_and_noninteractive_bare_invocation_never_bootstrap() {
        for args in [
            &["kavrix"][..],
            &["kavrix", "--help"],
            &["kavrix", "--version"],
            &["kavrix", "project", "--help"],
        ] {
            let calls = Cell::new(0);
            let _ = run_lazy(argv(args), || {
                calls.set(calls.get() + 1);
                AppContext::builder().build()
            });
            assert_eq!(calls.get(), 0, "{args:?} must not compose services");
        }
    }

    #[test]
    fn executable_route_bootstraps_exactly_once() {
        let calls = Cell::new(0);
        let _ = run_lazy(argv(&["kavrix", "frames", "init"]), || {
            calls.set(calls.get() + 1);
            AppContext::builder().build()
        });
        assert_eq!(calls.get(), 1);
    }
}
