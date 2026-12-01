//! Argument shape for `kavrix policy check`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "check",
        about: "Simulate one invocation without reading the credential.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("id")],
        templates: &[crate::commands::support::OptionTemplate::ExecutionRouting],
        options: &[crate::commands::support::flag(
            "json",
            "json",
            "Emit machine-readable output.",
        )],
        trailing: Some(crate::commands::support::TrailingSpec::required("child")),
        usage: Some("[options] <id> -- <executable> [args...]"),
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
