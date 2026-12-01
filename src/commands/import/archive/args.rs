//! Argument shape for `kavrix import archive`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "archive",
        about: "Authenticate a Kavrix export archive and import its credentials.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::TransferRouting],
        options: &[
            crate::commands::support::required_value(
                "file",
                "file",
                "path",
                "The export archive to import.",
            ),
            crate::commands::support::value(
                "prefix",
                "prefix",
                "prefix",
                "Name every imported credential under this prefix.",
            ),
            crate::commands::support::flag(
                "overwrite",
                "overwrite",
                "Replace credentials that already exist.",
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
