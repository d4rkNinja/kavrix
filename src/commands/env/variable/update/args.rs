//! Argument shape for `kavrix env/variable update`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "update",
        about: "Update an environment variable.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("project"),
            crate::commands::support::PositionalSpec::required("environment"),
            crate::commands::support::PositionalSpec::required("variable"),
        ],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value("rename", "rename", "name", "New variable name."),
            crate::commands::support::value("value", "value", "value", "Replacement direct value."),
            crate::commands::support::flag(
                "value-stdin",
                "value-stdin",
                "Read replacement direct value as a protected stdin frame.",
            ),
            crate::commands::support::value(
                "credential-id",
                "credential-id",
                "id",
                "Credential id to reference.",
            ),
            crate::commands::support::value(
                "field-key",
                "field-key",
                "key",
                "Credential field key to reference.",
            ),
            crate::commands::support::flag("sensitive", "sensitive", "Mark sensitive."),
            crate::commands::support::flag("non-sensitive", "non-sensitive", "Mark non-sensitive."),
            crate::commands::support::flag("required", "required", "Mark required."),
            crate::commands::support::flag("optional", "optional", "Mark optional."),
            crate::commands::support::value("description", "description", "text", "Description."),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
