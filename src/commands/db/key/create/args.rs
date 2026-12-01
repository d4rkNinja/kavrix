//! Argument shape for `kavrix db key create`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "create",
        about: "Create a protected key for sharing one local database.",
        hidden: false,
        positionals: &[],
        templates: &[
            crate::commands::support::OptionTemplate::DatabaseOwnerRouting,
            crate::commands::support::OptionTemplate::DatabaseSecrets,
        ],
        options: &[
            crate::commands::support::required_value(
                "output-key-file",
                "output-key-file",
                "path",
                "Fresh protected local-share database-key destination.",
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
