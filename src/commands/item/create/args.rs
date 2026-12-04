//! Argument shape for `kavrix item create`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "create",
        about: "Create a credential item.",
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
            crate::commands::support::flag(
                "value-stdin",
                "value-stdin",
                "Read the single required template value as one protected stdin frame.",
            ),
            crate::commands::support::flag(
                "values-stdin",
                "values-stdin",
                "Read a JSON field-value object as one protected stdin frame.",
            ),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
