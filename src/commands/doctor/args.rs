//! Argument shape for `kavrix doctor`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "doctor",
        about: "Decrypt and validate the local vault without revealing values.",
        hidden: false,
        positionals: &[],
        templates: &[
            crate::commands::support::OptionTemplate::LegacyDatabase,
            crate::commands::support::OptionTemplate::LegacyKey,
        ],
        options: &[
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
            crate::commands::support::flag(
                "heal",
                "heal",
                "Apply safe, reversible local-state repairs.",
            ),
            crate::commands::support::flag(
                "dry-run",
                "dry-run",
                "With --heal, list planned repairs without applying them.",
            ),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
