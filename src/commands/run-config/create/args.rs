//! Argument shape for `kavrix run-config create`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "create",
        about: "Create a reusable run configuration for a project.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("project"),
            crate::commands::support::PositionalSpec::required("name"),
        ],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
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
                "Executable to run (required).",
            ),
            crate::commands::support::repeated_value(
                "arg",
                "arg",
                "argument",
                "Child argument; may be repeated. Secret values are rejected at run time.",
            ),
            crate::commands::support::repeated_value(
                "environment",
                "environment",
                "name",
                "Environment to select, in order; may be repeated (1 to 8).",
            ),
            crate::commands::support::value(
                "working-directory",
                "working-directory",
                "segment",
                "Portable relative working-directory segment within the machine-local project root.",
            ),
            crate::commands::support::value(
                "timeout-ms",
                "timeout-ms",
                "milliseconds",
                "Execution timeout in milliseconds (maximum 86400000).",
            ),
            crate::commands::support::value(
                "on-conflict",
                "on-conflict",
                "mode",
                "Environment conflict behavior: reject or lastWins.",
            ),
            crate::commands::support::flag(
                "default",
                "default",
                "Make this the project's default run configuration.",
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
