//! Argument shape for `kavrix project edit`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "edit",
        about: "Edit project metadata.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required(
            "project",
        )],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value("name", "name", "name", "New project name."),
            crate::commands::support::value("description", "description", "text", "Description."),
            crate::commands::support::value("icon", "icon", "id", "Icon."),
            crate::commands::support::flag("clear-icon", "clear-icon", "Clear the icon."),
            crate::commands::support::value("color", "color", "color", "Color."),
            crate::commands::support::flag("clear-color", "clear-color", "Clear the color."),
            crate::commands::support::value(
                "working-directory",
                "working-directory",
                "segment",
                "Project working directory as a portable relative segment within the machine-local project root.",
            ),
            crate::commands::support::flag(
                "clear-working-directory",
                "clear-working-directory",
                "Clear the project working directory.",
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
