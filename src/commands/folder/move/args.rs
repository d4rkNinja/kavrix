//! Argument shape for `kavrix folder move`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "move",
        about: "Move a folder.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("folder")],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value(
                "parent",
                "parent",
                "folder",
                "Destination parent folder.",
            ),
            crate::commands::support::flag("root", "root", "Move to the vault root."),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
