//! Argument shape for `kavrix key share`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "share",
        about: "Create a protected whole-database share key.",
        hidden: true,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::KeyOnly],
        options: &[crate::commands::support::required_value(
            "destination",
            "destination",
            "path",
            "Destination whole-database share-key path.",
        )],
        trailing: None,
        usage: None,
    };

pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
