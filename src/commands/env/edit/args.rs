//! Argument shape for `kavrix env edit`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "edit",
        about: "Edit environment metadata.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("project"),
            crate::commands::support::PositionalSpec::required("environment"),
        ],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value("name", "name", "name", "New environment name."),
            crate::commands::support::value("description", "description", "text", "Description."),
            crate::commands::support::value(
                "working-directory",
                "working-directory",
                "segment",
                "Environment working directory as a portable relative segment within the machine-local project root.",
            ),
            crate::commands::support::flag(
                "clear-working-directory",
                "clear-working-directory",
                "Clear the environment working directory.",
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
