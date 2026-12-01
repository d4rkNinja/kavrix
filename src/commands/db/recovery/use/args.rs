//! Argument shape for `kavrix db recovery use`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "use",
        about: "Recover the same database root into a fresh owner key.",
        hidden: false,
        positionals: &[],
        templates: &[
            crate::commands::support::OptionTemplate::DatabaseOwnerRoutingNoKey,
            crate::commands::support::OptionTemplate::DatabaseSecrets,
        ],
        options: &[
            crate::commands::support::required_value(
                "recovery-file",
                "recovery-file",
                "path",
                "Protected database recovery-kit source.",
            ),
            crate::commands::support::required_value(
                "output-key-file",
                "output-key-file",
                "path",
                "Fresh protected database-owner key destination.",
            ),
            crate::commands::support::value(
                "anchor-file",
                "anchor-file",
                "path",
                "Fresh trusted anchor destination.",
            ),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
