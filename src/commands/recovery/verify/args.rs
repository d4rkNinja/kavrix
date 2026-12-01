//! Argument shape for `kavrix recovery verify`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "verify",
        about: "Verify a protected recovery kit against the current vault.",
        hidden: true,
        positionals: &[],
        templates: &[
            crate::commands::support::OptionTemplate::LegacyDatabaseOnly,
            crate::commands::support::OptionTemplate::ProfileSelection,
        ],
        options: &[
            crate::commands::support::defaulted_value(
                "key-file",
                "key-file",
                "path",
                "Portable-key path whose trusted revision anchor must be present.",
                "./kavrix.key",
            ),
            crate::commands::support::value("vault", "vault", "id", "Opaque vault identifier."),
            crate::commands::support::value(
                "recovery-file",
                "recovery-file",
                "path",
                "Protected recovery-kit file path.",
            ),
            crate::commands::support::flag(
                "recovery-passphrase-stdin",
                "recovery-passphrase-stdin",
                "Read the recovery-kit passphrase from standard input.",
            ),
            crate::commands::support::flag(
                "passphrase-stdin",
                "passphrase-stdin",
                "Alias of --recovery-passphrase-stdin for compatibility.",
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
