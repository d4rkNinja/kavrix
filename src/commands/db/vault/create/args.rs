//! Argument shape for `kavrix db vault create`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "create",
        about: "Create an independently encrypted vault.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("name")],
        templates: &[
            crate::commands::support::OptionTemplate::DatabaseOwnerRouting,
            crate::commands::support::OptionTemplate::DatabaseSecrets,
        ],
        options: &[crate::commands::support::flag(
            "json",
            "json",
            "Emit machine-readable output.",
        )],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
