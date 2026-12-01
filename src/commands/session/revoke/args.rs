//! Argument shape for `kavrix session revoke`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "revoke",
        about: "Remove the stored session unlock for the selected profile.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::ProfileSelection],
        options: &[crate::commands::support::flag(
            "json",
            "json",
            "Emit machine-readable output.",
        )],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
