//! Argument shape for `kavrix recovery status`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "status",
        about: "Show protected recovery-kit counts without revealing secrets.",
        hidden: true,
        positionals: &[],
        templates: &[
            crate::commands::support::OptionTemplate::LegacyDatabaseOnly,
            crate::commands::support::OptionTemplate::ProfileSelection,
        ],
        options: &[
            crate::commands::support::value("vault", "vault", "id", "Opaque vault identifier."),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
