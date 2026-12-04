//! Argument shape for `kavrix field remove`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "remove",
        about: "Archive one active field definition and value.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("name")],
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
            crate::commands::support::required_value(
                "item",
                "item",
                "title",
                "Credential item title.",
            ),
            crate::commands::support::flag(
                "yes",
                "yes",
                "Confirm field removal without an interactive prompt.",
            ),
            crate::commands::support::flag(
                "confirm",
                "confirm",
                "Confirm field removal without an interactive prompt.",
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
