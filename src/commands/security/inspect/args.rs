//! Argument shape for `kavrix security inspect`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "inspect",
        about: "Inspect cryptographic formats and protection metadata without authenticating.",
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
