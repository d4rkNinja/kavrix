//! Argument shape for `kavrix credential field add`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "add",
        about: "Add a custom field to a credential.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("name")],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::required_value("key", "key", "key", "Field key."),
            crate::commands::support::required_value("label", "label", "label", "Field label."),
            crate::commands::support::required_value("type", "type", "type", "Field type."),
            crate::commands::support::flag("required", "required", "Mark the field required."),
            crate::commands::support::flag("sensitive", "sensitive", "Mark the field sensitive."),
            crate::commands::support::flag(
                "no-sensitive",
                "no-sensitive",
                "Mark the field non-sensitive.",
            ),
            crate::commands::support::flag(
                "value-stdin",
                "value-stdin",
                "Read the initial value as one protected stdin frame.",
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
