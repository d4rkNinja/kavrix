//! Argument shape for `kavrix recovery create`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "create",
        about: "Create an encrypted recovery kit for replacing a lost key file.",
        hidden: true,
        positionals: &[],
        templates: &[
            crate::commands::support::OptionTemplate::LegacyDatabase,
            crate::commands::support::OptionTemplate::LegacyKey,
        ],
        options: &[
            crate::commands::support::value(
                "recovery-file",
                "recovery-file",
                "path",
                "Protected recovery-kit file path.",
            ),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
            crate::commands::support::flag(
                "overwrite",
                "overwrite",
                "Replace an existing recovery-kit file explicitly.",
            ),
            crate::commands::support::flag(
                "recovery-passphrase-stdin",
                "recovery-passphrase-stdin",
                "Read the recovery-kit passphrase from standard input.",
            ),
            crate::commands::support::flag(
                "secrets-stdin",
                "secrets-stdin",
                "Alias of --recovery-passphrase-stdin for compatibility.",
            ),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
