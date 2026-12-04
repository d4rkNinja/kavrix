//! Argument shape for `kavrix auth change-passphrase`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "change-passphrase",
        about: "Change the master passphrase protecting the owner key.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::AuthKey],
        options: &[crate::commands::support::flag(
            "new-passphrase-stdin",
            "new-passphrase-stdin",
            "Read replacement passphrase frames from standard input.",
        )],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
