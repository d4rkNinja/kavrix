//! Argument shape for `kavrix vault list`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "list",
        about: "List vault identifiers stored in the selected MongoDB collection.",
        hidden: true,
        positionals: &[],
        templates: &[
            crate::commands::support::OptionTemplate::LegacyDatabaseOnly,
            crate::commands::support::OptionTemplate::ProfileSelection,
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
