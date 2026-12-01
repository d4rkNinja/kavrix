//! Argument shape for `kavrix export`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "export",
        about: "Seal the credentials of the selected database vault into a protected export archive.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::TransferRouting],
        options: &[
            crate::commands::support::flag(
                "structured",
                "structured",
                "Export the complete structured vault.",
            ),
            crate::commands::support::flag(
                "include-policies",
                "include-policies",
                "With --structured, include stored policies as inert review candidates.",
            ),
            crate::commands::support::required_value(
                "file",
                "file",
                "path",
                "Export archive destination path.",
            ),
            crate::commands::support::value(
                "prefix",
                "prefix",
                "prefix",
                "Export only credentials whose name starts with this prefix.",
            ),
            crate::commands::support::flag(
                "overwrite",
                "overwrite",
                "Replace an existing archive file.",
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
