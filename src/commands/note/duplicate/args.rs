//! Argument shape for `kavrix note duplicate`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "duplicate",
        about: "Duplicate a secure note as a new encrypted record.",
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
                "new-title",
                "new-title",
                "new-title",
                "Title for the copy (defaults to the source title with a ' (copy)' suffix).",
            ),
            crate::commands::support::flag(
                "confirm",
                "confirm",
                "Confirm duplicating a sensitive note.",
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
