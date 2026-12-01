//! Argument shape for `kavrix update`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "update",
        about: "Upgrade a supported global install of kavrix.",
        hidden: false,
        positionals: &[],
        templates: &[],
        options: &[
            crate::commands::support::flag(
                "check",
                "check",
                "Report whether a newer release is available without installing.",
            ),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
            crate::commands::support::defaulted_value(
                "tag",
                "tag",
                "dist-tag",
                "Package dist-tag to follow.",
                "latest",
            ),
            crate::commands::support::value(
                "registry",
                "registry",
                "url",
                "HTTPS package registry URL.",
            ),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
