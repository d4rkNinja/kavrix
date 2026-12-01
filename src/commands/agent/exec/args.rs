//! Argument shape for `kavrix agent exec`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "exec",
        about: "Request one authorized operation from the running Kavrix agent broker.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required(
            "permission",
        )],
        templates: &[],
        options: &[
            crate::commands::support::flag(
                "dry-run",
                "dry-run",
                "Validate the permission against project agent config without contacting a broker.",
            ),
            crate::commands::support::value("config", "config", "path", "Dry-run project file."),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
        ],
        trailing: Some(crate::commands::support::TrailingSpec::optional(
            "operation",
        )),
        usage: Some("<permission> [options] -- <executable> [args...]"),
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
