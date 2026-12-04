//! Argument shape for `kavrix tag merge`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "merge",
        about: "Merge one tag into another transactionally.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("source"),
            crate::commands::support::PositionalSpec::required("target"),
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
