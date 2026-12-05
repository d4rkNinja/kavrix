//! Argument shape for `kavrix project remove`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "remove",
        about: "Remove a project.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required(
            "project",
        )],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value(
                "confirm-name",
                "confirm-name",
                "name",
                "Exact project name confirmation.",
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
