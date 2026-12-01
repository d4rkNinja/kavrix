//! Argument shape for `kavrix item history list`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "list",
        about: "List history versions with revision and timestamp only.",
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
            crate::commands::support::defaulted_value(
                "limit",
                "limit",
                "count",
                "Maximum versions to report (default 50, maximum 500).",
                "50",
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
