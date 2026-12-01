//! Argument shape for `kavrix backup verify`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "verify",
        about: "Authenticate one backup archive and report its metadata.",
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
            crate::commands::support::flag(
                "passphrase-stdin",
                "passphrase-stdin",
                "Read the backup passphrase from stdin.",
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
