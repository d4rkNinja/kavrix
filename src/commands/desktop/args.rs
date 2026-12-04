//! Argument shape for `kavrix desktop`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "desktop",
        about: "Open the Kavrix desktop application.",
        hidden: false,
        positionals: &[],
        templates: &[],
        options: &[],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
