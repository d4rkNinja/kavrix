//! Argument shape for `kavrix security crypto`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "crypto",
        about: "Show reviewed fixed cryptographic suite information.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::KeyOnly],
        options: &[],
        trailing: None,
        usage: None,
    };

pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
