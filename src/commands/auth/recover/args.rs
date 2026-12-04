//! Argument shape for `kavrix auth recover`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "recover",
        about: "Reset the master passphrase using a protected recovery kit.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::AuthKey],
        options: &[
            crate::commands::support::required_value(
                "recovery-file",
                "recovery-file",
                "path",
                "Protected recovery-kit file path.",
            ),
            crate::commands::support::flag(
                "recovery-passphrase-stdin",
                "recovery-passphrase-stdin",
                "Read the recovery-kit passphrase from standard input.",
            ),
            crate::commands::support::flag(
                "new-passphrase-stdin",
                "new-passphrase-stdin",
                "Read the new master passphrase frames from standard input.",
            ),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
