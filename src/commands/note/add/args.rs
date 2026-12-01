//! Argument shape for `kavrix note add`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "add",
        about: "Add one note from protected input.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("item"),
            crate::commands::support::PositionalSpec::required("title"),
        ],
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
            crate::commands::support::flag(
                "content-stdin",
                "content-stdin",
                "Read the note content from protected stdin.",
            ),
            crate::commands::support::flag(
                "content-stdin-base64",
                "content-stdin-base64",
                "Read one base64-encoded note-content frame from protected stdin.",
            ),
            crate::commands::support::flag(
                "sensitive",
                "sensitive",
                "Mask the note content by default and gate every reveal.",
            ),
            crate::commands::support::flag(
                "pin",
                "pin",
                "Pin the note to the top of the item listing.",
            ),
            crate::commands::support::flag(
                "no-pin",
                "no-pin",
                "Store the note unpinned (the default).",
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
