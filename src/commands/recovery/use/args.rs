//! Argument shape for `kavrix recovery use`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "use",
        about: "Use a protected recovery kit to create and bind new keys.",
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
            crate::commands::support::value(
                "output-recovery-file",
                "output-recovery-file",
                "path",
                "Destination protected recovery-kit file path.",
            ),
            crate::commands::support::flag(
                "recovery-passphrase-stdin",
                "recovery-passphrase-stdin",
                "Read the recovery-kit passphrase from standard input.",
            ),
            crate::commands::support::flag(
                "new-passphrase-stdin",
                "new-passphrase-stdin",
                "Read the new key-file passphrase from standard input.",
            ),
            crate::commands::support::value(
                "output-key-file",
                "output-key-file",
                "path",
                "Destination protected key-file path.",
            ),
            crate::commands::support::value(
                "destination",
                "destination",
                "path",
                "Destination protected key-file path.",
            ),
            crate::commands::support::flag(
                "overwrite",
                "overwrite",
                "Replace an existing destination key file explicitly.",
            ),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
