//! Argument shape for `kavrix project init`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "init",
        about: "Initialize a project in this vault.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("name")],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value("description", "description", "text", "Description."),
            crate::commands::support::flag(
                "non-interactive",
                "non-interactive",
                "Require all inputs to be supplied explicitly.",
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
