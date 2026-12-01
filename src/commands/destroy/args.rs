//! Argument shape for `kavrix destroy`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "destroy",
        about: "Permanently destroy one authenticated vault and its active files.",
        hidden: true,
        positionals: &[],
        templates: &[
            crate::commands::support::OptionTemplate::LegacyDatabase,
            crate::commands::support::OptionTemplate::LegacyKey,
        ],
        options: &[
            crate::commands::support::flag(
                "confirmation-stdin",
                "confirmation-stdin",
                "Read exactly two destruction confirmations from the protected stdin flow.",
            ),
            crate::commands::support::repeated_value(
                "artifact",
                "artifact",
                "path",
                "Additional Kavrix key, anchor, or recovery file bound to this vault.",
            ),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
