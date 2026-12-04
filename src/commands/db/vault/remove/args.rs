//! Argument shape for `kavrix db vault remove`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "remove",
        about: "Remove one vault from the encrypted catalog.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required(
            "vaultId",
        )],
        templates: &[
            crate::commands::support::OptionTemplate::DatabaseOwnerRouting,
            crate::commands::support::OptionTemplate::DatabaseSecrets,
        ],
        options: &[
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
            crate::commands::support::value(
                "confirm-name",
                "confirm-name",
                "name",
                "Exact current vault label confirmation (required in automation).",
            ),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
