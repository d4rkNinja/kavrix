//! Argument shape for `kavrix note history list`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "list",
        about: "List secret-free secure-note history versions.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("title")],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value(
                "credential",
                "credential",
                "credential",
                "Credential scope for an attached note.",
            ),
            crate::commands::support::value(
                "limit",
                "limit",
                "limit",
                "Maximum versions to return (1-500).",
            ),
            crate::commands::support::flag(
                "include-archived",
                "include-archived",
                "Include history of an archived note.",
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
