//! Argument shape for `kavrix mv`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "mv",
        about: "Rename a credential, keeping its encrypted value.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("from"),
            crate::commands::support::PositionalSpec::required("to"),
        ],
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
