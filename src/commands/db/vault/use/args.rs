//! Argument shape for `kavrix db vault use`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "use",
        about: "Select the default vault for one protected datastore profile.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required(
            "vaultId",
        )],
        templates: &[
            crate::commands::support::OptionTemplate::DatabaseOwnerRouting,
            crate::commands::support::OptionTemplate::DatabaseSecrets,
        ],
        options: &[],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
