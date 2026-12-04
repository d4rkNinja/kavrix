//! Argument shape for `kavrix security verify`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "verify",
        about: "Authenticate and verify database security integrity.",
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
