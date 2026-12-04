//! Argument shape for `kavrix credential list`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "list",
        about: "List or search credentials.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::optional(
            "pattern",
        )],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value(
                "limit",
                "limit",
                "count",
                "Maximum matches to display.",
            ),
            crate::commands::support::value(
                "template",
                "template",
                "id",
                "Filter by built-in template id.",
            ),
            crate::commands::support::flag(
                "include-removed",
                "include-removed",
                "Include removed credentials.",
            ),
            crate::commands::support::value(
                "sort",
                "sort",
                "key",
                "Sort by name, template, created, or updated.",
            ),
            crate::commands::support::flag("desc", "desc", "Sort in descending order."),
            crate::commands::support::value(
                "folder",
                "folder",
                "folder",
                "Filter by folder id, exact name, or validated path.",
            ),
            crate::commands::support::flag(
                "include-descendants",
                "include-descendants",
                "Include credentials in descendant folders.",
            ),
            crate::commands::support::flag(
                "unfiled",
                "unfiled",
                "Show only credentials without a folder.",
            ),
            crate::commands::support::repeated_value(
                "tag",
                "tag",
                "tag",
                "Repeatable managed tag filter.",
            ),
            crate::commands::support::flag(
                "match-any",
                "match-any",
                "Match any selected tag instead of all tags.",
            ),
            crate::commands::support::flag(
                "without-tags",
                "without-tags",
                "Show only credentials without tags.",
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
