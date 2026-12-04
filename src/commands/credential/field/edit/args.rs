//! Argument shape for `kavrix credential field edit`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "edit",
        about: "Update or clear one field value.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("name"),
            crate::commands::support::PositionalSpec::required("key"),
        ],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value("label", "label", "label", "New field label."),
            crate::commands::support::flag(
                "value-stdin",
                "value-stdin",
                "Read the new value as one protected stdin frame.",
            ),
            crate::commands::support::flag(
                "values-stdin",
                "values-stdin",
                "Read a JSON field-value patch object as one protected stdin frame.",
            ),
            crate::commands::support::flag("clear", "clear", "Clear the stored value."),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
