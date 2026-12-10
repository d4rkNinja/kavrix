//! Argument shape for `kavrix project root set`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "set",
        about: "Record the machine-local root directory for a project on this machine.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("project"),
            crate::commands::support::PositionalSpec::required("path"),
        ],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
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
