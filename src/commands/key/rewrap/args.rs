//! Argument shape for `kavrix key rewrap`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "rewrap",
        about: "Replace a key-file passphrase without changing its vault binding.",
        hidden: true,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::KeyOnly],
        options: &[crate::commands::support::flag(
            "new-passphrase-stdin",
            "new-passphrase-stdin",
            "Read the replacement key-file passphrase from standard input.",
        )],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
