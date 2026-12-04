//! Argument shape for `kavrix destroy`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "destroy",
        about: "Permanently destroy one authenticated database, all vaults, and validated Kavrix artifacts.",
        hidden: true,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::ProfileSelection],
        options: &[
            crate::commands::support::JSON,
            crate::commands::support::flag(
                "passphrase-stdin",
                "passphrase-stdin",
                "Read the key-file passphrase from standard input (never from an argument).",
            ),
            crate::commands::support::flag(
                "confirmation-stdin",
                "confirmation-stdin",
                "Read exactly two destruction confirmations from the protected stdin flow.",
            ),
            crate::commands::support::repeated_value(
                "artifact",
                "artifact",
                "path",
                "Additional Kavrix owner/share key or recovery kit bound to this database; adjacent anchors are included automatically.",
            ),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
