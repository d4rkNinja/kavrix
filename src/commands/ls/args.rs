//! Argument shape for `kavrix ls`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "ls",
        about: "List credential names, or filter them with a glob or substring pattern.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::optional(
            "pattern",
        )],
        templates: &[
            crate::commands::support::OptionTemplate::LegacyDatabase,
            crate::commands::support::OptionTemplate::LegacyKey,
        ],
        options: &[
            crate::commands::support::defaulted_value(
                "limit",
                "limit",
                "count",
                "Maximum matches to display.",
                "50",
            ),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
            crate::commands::support::flag(
                "ignore-case",
                "ignore-case",
                "Match the pattern case-insensitively (the default).",
            ),
            crate::commands::support::flag(
                "case-sensitive",
                "case-sensitive",
                "Match the pattern case-sensitively.",
            ),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
