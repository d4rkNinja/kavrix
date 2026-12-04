//! Argument shape for `kavrix note list`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "list",
        about: "List secure-note metadata.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value(
                "credential",
                "credential",
                "credential",
                "List notes attached to this credential.",
            ),
            crate::commands::support::value("folder", "folder", "folder", "Filter by folder."),
            crate::commands::support::repeated_value("tag", "tag", "tag", "Repeatable tag filter."),
            crate::commands::support::flag("pinned", "pinned", "Show pinned notes only."),
            crate::commands::support::value("query", "query", "text", "Search note titles."),
            crate::commands::support::value("limit", "limit", "count", "Maximum notes to display."),
            crate::commands::support::flag(
                "include-archived",
                "include-archived",
                "Include archived notes.",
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
