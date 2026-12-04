//! Argument shape for `kavrix field set`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "set",
        about: "Set a typed field value from protected input.",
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
                "value-stdin",
                "value-stdin",
                "Read a field value from protected stdin.",
            ),
            crate::commands::support::flag(
                "value-stdin-base64",
                "value-stdin-base64",
                "Read one base64-encoded field value frame from protected stdin.",
            ),
            crate::commands::support::value(
                "label",
                "label",
                "label",
                "New field label for a metadata-only relabel.",
            ),
            crate::commands::support::required_value(
                "type",
                "type",
                "type",
                "Canonical field type or supported alias.",
            ),
            crate::commands::support::flag(
                "sensitive",
                "sensitive",
                "Mark an otherwise public field as sensitive.",
            ),
            crate::commands::support::flag(
                "public",
                "public",
                "Explicitly make an environment-map field non-sensitive.",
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
