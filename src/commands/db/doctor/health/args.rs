//! Argument shape for `kavrix db doctor health`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "health",
        about: "Verify encrypted database binding, snapshot authenticity, and rollback anchor.",
        hidden: false,
        positionals: &[],
        templates: &[
            crate::commands::support::OptionTemplate::DatabaseOwnerRouting,
            crate::commands::support::OptionTemplate::DatabaseSecrets,
        ],
        options: &[
            crate::commands::support::flag(
                "accept-current",
                "accept-current",
                "Re-anchor the local rollback guard after manually verifying it.",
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
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
