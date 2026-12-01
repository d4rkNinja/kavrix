//! Argument shape for `kavrix session enable`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "enable",
        about: "Seal unlock material for the selected profile behind the OS credential store.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::ProfileSelection],
        options: &[
            crate::commands::support::defaulted_value(
                "ttl-hours",
                "ttl-hours",
                "hours",
                "Session lifetime in hours after enable (default 12; 1-8760).",
                "12",
            ),
            crate::commands::support::flag(
                "passphrase-stdin",
                "passphrase-stdin",
                "Read the key-file passphrase from standard input.",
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
