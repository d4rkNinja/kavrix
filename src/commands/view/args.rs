//! Argument shape for `kavrix view`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "view",
        about: "Show a readable vault dashboard or one credential card.",
        hidden: true,
        positionals: &[crate::commands::support::PositionalSpec::optional("name")],
        templates: &[
            crate::commands::support::OptionTemplate::LegacyDatabase,
            crate::commands::support::OptionTemplate::LegacyKey,
        ],
        options: &[
            crate::commands::support::flag(
                "reveal",
                "reveal",
                "Reveal one named credential in an interactive terminal only.",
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
