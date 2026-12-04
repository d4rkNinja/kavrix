//! Argument shape for `kavrix folder create`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "create",
        about: "Create a root or nested folder.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("name")],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value(
                "parent",
                "parent",
                "folder",
                "Parent folder id, exact name, or path.",
            ),
            crate::commands::support::value(
                "description",
                "description",
                "text",
                "Folder description.",
            ),
            crate::commands::support::value("icon", "icon", "id", "Optional icon identifier."),
            crate::commands::support::value(
                "color",
                "color",
                "color",
                "Optional color identifier.",
            ),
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
