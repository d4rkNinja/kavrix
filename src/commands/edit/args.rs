//! Argument shape for `kavrix edit`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "edit",
        about: "Edit a credential description, expiry, rotation, or field values.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("name")],
        templates: &[
            crate::commands::support::OptionTemplate::LegacyDatabase,
            crate::commands::support::OptionTemplate::LegacyKey,
        ],
        options: &[
            crate::commands::support::value(
                "description",
                "description",
                "text",
                "New description.",
            ),
            crate::commands::support::value(
                "expires-at",
                "expires-at",
                "timestamp",
                "New expiry timestamp.",
            ),
            crate::commands::support::value(
                "rotate-days",
                "rotate-days",
                "days",
                "Rotation interval in days.",
            ),
            crate::commands::support::flag(
                "clear-description",
                "clear-description",
                "Clear the description.",
            ),
            crate::commands::support::flag(
                "clear-expires-at",
                "clear-expires-at",
                "Clear the expiry timestamp.",
            ),
            crate::commands::support::flag(
                "values-stdin",
                "values-stdin",
                "Read a JSON field-value patch object as one protected stdin frame.",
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
