//! Argument shape for `kavrix run-config duplicate`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "duplicate",
        about: "Duplicate a run configuration under a new name.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("project"),
            crate::commands::support::PositionalSpec::required("run-config"),
            crate::commands::support::PositionalSpec::required("new-name"),
        ],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[crate::commands::support::flag(
            "json",
            "json",
            "Emit machine-readable output.",
        )],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
