//! Argument shape for `kavrix env rename`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "rename",
        about: "Rename an environment.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("project"),
            crate::commands::support::PositionalSpec::required("environment"),
        ],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::required_value(
                "name",
                "name",
                "name",
                "New environment name.",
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
