//! Argument shape for `kavrix folder edit`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "edit",
        about: "Edit folder metadata.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("folder")],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value(
                "description",
                "description",
                "text",
                "Folder description.",
            ),
            crate::commands::support::flag(
                "clear-description",
                "clear-description",
                "Clear the folder description.",
            ),
            crate::commands::support::value("icon", "icon", "id", "Icon identifier."),
            crate::commands::support::flag("clear-icon", "clear-icon", "Clear the icon."),
            crate::commands::support::value("color", "color", "color", "Color identifier."),
            crate::commands::support::flag("clear-color", "clear-color", "Clear the color."),
            crate::commands::support::value(
                "sort-order",
                "sort-order",
                "number",
                "Display ordering.",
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
