//! Argument shape for `kavrix security status`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "status",
        about: "Inspect structural security and key-protection status.",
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
