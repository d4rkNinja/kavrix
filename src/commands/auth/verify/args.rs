//! Argument shape for `kavrix auth verify`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "verify",
        about: "Verify the current master passphrase and protected owner key.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::AuthKey],
        options: &[],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
