//! Argument shape for `kavrix doctor health`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "health",
        about: "Run fail-closed health checks; with --heal, apply safe local-state repairs.",
        hidden: false,
        positionals: &[],
        templates: &[
            crate::commands::support::OptionTemplate::LegacyDatabase,
            crate::commands::support::OptionTemplate::LegacyKey,
        ],
        options: &[
            crate::commands::support::flag(
                "accept-current",
                "accept-current",
                "Initialize a missing local rollback anchor only after manually verifying the current vault.",
            ),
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
