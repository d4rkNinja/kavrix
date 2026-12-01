//! Argument shape for `kavrix has`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "has",
        about: "Check whether a credential exists without revealing its value.",
        hidden: true,
        positionals: &[crate::commands::support::PositionalSpec::required("name")],
        templates: &[
            crate::commands::support::OptionTemplate::LegacyDatabase,
            crate::commands::support::OptionTemplate::LegacyKey,
        ],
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
