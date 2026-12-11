//! Argument shape for `kavrix usage list`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "list",
        about: "List usage or execution records.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value(
                "project-id",
                "project-id",
                "id",
                "Filter by project id.",
            ),
            crate::commands::support::value(
                "environment-id",
                "environment-id",
                "id",
                "Filter by environment id.",
            ),
            crate::commands::support::value(
                "credential-id",
                "credential-id",
                "id",
                "Filter by credential id.",
            ),
            crate::commands::support::value(
                "execution-id",
                "execution-id",
                "id",
                "Filter by execution id.",
            ),
            crate::commands::support::value("agent-id", "agent-id", "id", "Filter by agent id."),
            crate::commands::support::value(
                "event-type",
                "event-type",
                "type",
                "Filter events by recorded event type.",
            ),
            crate::commands::support::value(
                "since",
                "since",
                "timestamp",
                "Inclusive start timestamp.",
            ),
            crate::commands::support::value(
                "until",
                "until",
                "timestamp",
                "Inclusive end timestamp.",
            ),
            crate::commands::support::value("cursor", "cursor", "cursor", "Pagination cursor."),
            crate::commands::support::value("limit", "limit", "count", "Maximum rows (1-200)."),
            crate::commands::support::value(
                "status",
                "status",
                "status",
                "Filter rows by lifecycle status.",
            ),
            crate::commands::support::flag(
                "active",
                "active",
                "List only non-terminal executions (implies --executions).",
            ),
            crate::commands::support::value(
                "export",
                "export",
                "path",
                "Export the sanitized listing as JSON to this new file, or - for stdout.",
            ),
            crate::commands::support::flag(
                "executions",
                "executions",
                "List executions instead of events.",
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
