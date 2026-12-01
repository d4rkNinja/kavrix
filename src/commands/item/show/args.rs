//! Argument shape for `kavrix item show`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "show",
        about: "Show item metadata and redacted field states.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("title")],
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
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
