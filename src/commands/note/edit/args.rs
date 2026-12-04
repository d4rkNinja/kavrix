//! Argument shape for `kavrix note edit`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "edit",
        about: "Edit a secure note.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("title")],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::flag(
                "content-stdin",
                "content-stdin",
                "Read replacement note content as one protected stdin frame.",
            ),
            crate::commands::support::flag(
                "content-stdin-base64",
                "content-stdin-base64",
                "Read base64-encoded multiline replacement content.",
            ),
            crate::commands::support::value(
                "new-title",
                "new-title",
                "title",
                "Replacement note title.",
            ),
            crate::commands::support::value("format", "format", "format", "plain or markdown."),
            crate::commands::support::value(
                "sensitivity",
                "sensitivity",
                "level",
                "sensitive or standard.",
            ),
            crate::commands::support::flag(
                "confirm-downgrade",
                "confirm-downgrade",
                "Confirm sensitive-to-standard reclassification.",
            ),
            crate::commands::support::value(
                "credential",
                "credential",
                "credential",
                "Credential scope for an attached note.",
            ),
            crate::commands::support::value(
                "folder",
                "folder",
                "folder",
                "Replacement folder for a standalone note.",
            ),
            crate::commands::support::flag(
                "clear-folder",
                "clear-folder",
                "Move standalone note to vault root.",
            ),
            crate::commands::support::repeated_value(
                "tag",
                "tag",
                "tag",
                "Replacement tag; repeat as needed.",
            ),
            crate::commands::support::flag(
                "clear-tags",
                "clear-tags",
                "Remove all standalone-note tags.",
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
