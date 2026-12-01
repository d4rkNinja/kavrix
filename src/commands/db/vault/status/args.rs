//! Argument shape for `kavrix db vault status`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "status",
        about: "Show authenticated vault metadata.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required(
            "vaultId",
        )],
        templates: &[
            crate::commands::support::OptionTemplate::DatabaseOwnerRouting,
            crate::commands::support::OptionTemplate::DatabaseSecrets,
        ],
        options: &[crate::commands::support::flag(
            "show-labels",
            "show-labels",
            "Include the decrypted private label for the authenticated owner.",
        )],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
