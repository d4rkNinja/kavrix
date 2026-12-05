//! Argument shape for `kavrix env/variable add`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "add",
        about: "Add an environment variable.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("project"),
            crate::commands::support::PositionalSpec::required("environment"),
            crate::commands::support::PositionalSpec::required("variable"),
        ],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value(
                "value",
                "value",
                "value",
                "Direct value (prefer stdin for secrets).",
            ),
            crate::commands::support::flag(
                "value-stdin",
                "value-stdin",
                "Read the direct value as a protected stdin frame.",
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
            crate::commands::support::flag(
                "non-sensitive",
                "non-sensitive",
                "Mark the variable non-sensitive.",
            ),
            crate::commands::support::flag(
                "required",
                "required",
                "Require the variable during validation.",
            ),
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
