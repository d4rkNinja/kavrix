//! Argument shape for `kavrix item history restore`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "restore",
        about: "Restore an authenticated item snapshot as a fresh revision without displaying values.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("title"),
            crate::commands::support::PositionalSpec::required("version"),
        ],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::required_value(
                "context",
                "context",
                "name",
                "Project context name.",
            ),
            crate::commands::support::required_value(
                "service",
                "service",
                "name",
                "Service/group name.",
            ),
            crate::commands::support::flag(
                "yes",
                "yes",
                "Confirm restoring the selected version without prompting.",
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
