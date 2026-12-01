//! Argument shape for `kavrix backup restore`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "restore",
        about: "Authenticate one backup archive and write its database file to a new destination.",
        hidden: false,
        positionals: &[],
        templates: &[],
        options: &[
            crate::commands::support::required_value(
                "file",
                "file",
                "path",
                "Backup archive path.",
            ),
            crate::commands::support::required_value(
                "data-file",
                "data-file",
                "path",
                "Restored database file destination.",
            ),
            crate::commands::support::flag(
                "passphrase-stdin",
                "passphrase-stdin",
                "Read the backup passphrase from stdin.",
            ),
            crate::commands::support::flag(
                "overwrite",
                "overwrite",
                "Replace an existing destination file.",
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
