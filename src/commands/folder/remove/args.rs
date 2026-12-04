//! Argument shape for `kavrix folder remove`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "remove",
        about: "Remove a folder using an explicit content strategy.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("folder")],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::flag(
                "contents-to-parent",
                "contents-to-parent",
                "Move contents to the parent folder.",
            ),
            crate::commands::support::flag(
                "contents-to-root",
                "contents-to-root",
                "Move contents to the vault root.",
            ),
            crate::commands::support::flag(
                "recursive",
                "recursive",
                "Recursively archive contained credentials and notes.",
            ),
            crate::commands::support::flag(
                "confirm",
                "confirm",
                "Confirm destructive or association-changing removal.",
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
