//! Argument shape for `kavrix tag edit`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "edit",
        about: "Edit a tag.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("tag")],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value("name", "name", "name", "New display name."),
            crate::commands::support::value("color", "color", "color", "Color identifier."),
            crate::commands::support::flag("clear-color", "clear-color", "Clear the color."),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
