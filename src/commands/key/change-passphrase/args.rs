//! Argument shape for `kavrix key change_passphrase`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "change-passphrase",
        about: "Change the passphrase protecting the owner key file.",
        hidden: true,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::KeyOnly],
        options: &[crate::commands::support::flag(
            "new-passphrase-stdin",
            "new-passphrase-stdin",
            "Read replacement passphrase frames from standard input.",
        )],
        trailing: None,
        usage: None,
    };

pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
