//! Argument shape for `kavrix run-config edit`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "edit",
        about: "Edit a run configuration.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("project"),
            crate::commands::support::PositionalSpec::required("run-config"),
        ],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value("name", "name", "name", "New configuration name."),
            crate::commands::support::value(
                "description",
                "description",
                "text",
                "Configuration description.",
            ),
            crate::commands::support::value(
                "executable",
                "executable",
                "path-or-name",
                "Executable to run.",
            ),
            crate::commands::support::repeated_value(
                "arg",
                "arg",
                "argument",
                "Replace the full argument list; may be repeated (repeat zero times only with --clear-args).",
            ),
            crate::commands::support::flag(
                "clear-args",
                "clear-args",
                "Clear all child arguments.",
            ),
            crate::commands::support::repeated_value(
                "environment",
                "environment",
                "name",
                "Replace the full ordered environment selection; may be repeated (1 to 8).",
            ),
            crate::commands::support::value(
                "working-directory",
                "working-directory",
                "segment",
                "Portable relative working-directory segment.",
            ),
            crate::commands::support::flag(
                "clear-working-directory",
                "clear-working-directory",
                "Clear the working-directory segment.",
            ),
            crate::commands::support::value(
                "timeout-ms",
                "timeout-ms",
                "milliseconds",
                "Execution timeout in milliseconds (maximum 86400000).",
            ),
            crate::commands::support::flag("clear-timeout", "clear-timeout", "Clear the timeout."),
            crate::commands::support::value(
                "on-conflict",
                "on-conflict",
                "mode",
                "Environment conflict behavior: reject or lastWins.",
            ),
            crate::commands::support::flag(
                "clear-on-conflict",
                "clear-on-conflict",
                "Clear the saved conflict strategy.",
            ),
            crate::commands::support::flag(
                "default",
                "default",
                "Make this the project's default run configuration.",
            ),
            crate::commands::support::flag(
                "no-default",
                "no-default",
                "Remove the default flag from this configuration.",
            ),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
