//! Argument shape for `kavrix backup create`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "create",
        about: "Seal the local database file into a passphrase-protected backup archive.",
        hidden: false,
        positionals: &[],
        templates: &[],
        options: &[
            crate::commands::support::flag(
                "include-firewall",
                "include-firewall",
                "Include the encrypted policies, grants, and audit sidecar.",
            ),
            crate::commands::support::required_value(
                "file",
                "file",
                "path",
                "Backup archive destination path.",
            ),
            crate::commands::support::value("profile", "profile", "id", "Bound database profile."),
            crate::commands::support::value(
                "profile-config-dir",
                "profile-config-dir",
                "path",
                "Protected profile configuration directory.",
            ),
            crate::commands::support::value(
                "config-dir",
                "config-dir",
                "path",
                "Protected profile configuration directory.",
            ),
            crate::commands::support::flag(
                "passphrase-stdin",
                "passphrase-stdin",
                "Read the new backup passphrase twice from stdin frames.",
            ),
            crate::commands::support::flag(
                "overwrite",
                "overwrite",
                "Replace an existing archive file.",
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
