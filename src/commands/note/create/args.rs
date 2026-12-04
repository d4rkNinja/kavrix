//! Argument shape for `kavrix note create`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "create",
        about: "Create a standalone or credential-attached secure note.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("title")],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::flag(
                "content-stdin",
                "content-stdin",
                "Read note content as one protected stdin frame.",
            ),
            crate::commands::support::flag(
                "content-stdin-base64",
                "content-stdin-base64",
                "Read base64-encoded multiline note content as one protected stdin frame.",
            ),
            crate::commands::support::value("format", "format", "format", "plain or markdown."),
            crate::commands::support::value(
                "sensitivity",
                "sensitivity",
                "level",
                "sensitive or standard.",
            ),
            crate::commands::support::flag(
                "standard",
                "standard",
                "Mark the note as standard sensitivity.",
            ),
            crate::commands::support::value(
                "credential",
                "credential",
                "credential",
                "Attach to this credential name.",
            ),
            crate::commands::support::value(
                "folder",
                "folder",
                "folder",
                "Folder for a standalone note.",
            ),
            crate::commands::support::repeated_value(
                "tag",
                "tag",
                "tag",
                "Repeatable tag for a standalone note.",
            ),
            crate::commands::support::flag("pin", "pin", "Pin the note."),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
