//! Argument shape for `kavrix policy suggest`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "suggest",
        about: "Suggest review-only least-privilege policy tightenings.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::ExecutionRouting],
        options: &[
            crate::commands::support::defaulted_value(
                "limit",
                "limit",
                "count",
                "Maximum retained audit events to inspect.",
                "100",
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
