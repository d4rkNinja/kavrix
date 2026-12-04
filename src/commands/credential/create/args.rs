//! Argument shape for `kavrix credential create`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "create",
        about: "Create a credential from a built-in template.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::required_value("name", "name", "name", "Credential name."),
            crate::commands::support::value(
                "template",
                "template",
                "id",
                "Built-in template id (default generic-secret).",
            ),
            crate::commands::support::value(
                "description",
                "description",
                "text",
                "Credential description.",
            ),
            crate::commands::support::value(
                "folder",
                "folder",
                "folder",
                "Optional owning folder id, exact name, or validated path.",
            ),
            crate::commands::support::repeated_value("tag", "tag", "tag", "Repeatable tag."),
            crate::commands::support::value(
                "expires-at",
                "expires-at",
                "timestamp",
                "Expiry timestamp.",
            ),
            crate::commands::support::flag(
                "value-stdin",
                "value-stdin",
                "Read the single required value as one protected stdin frame.",
            ),
            crate::commands::support::flag(
                "values-stdin",
                "values-stdin",
                "Read a JSON field-value object as one protected stdin frame.",
            ),
            crate::commands::support::flag(
                "definition-stdin",
                "definition-stdin",
                "Read a JSON credential definition as one protected stdin frame.",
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
