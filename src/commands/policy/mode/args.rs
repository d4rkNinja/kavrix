//! Argument shape for `kavrix policy mode`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "mode",
        about: "Read or set the encrypted execution policy mode.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::optional("mode")],
        templates: &[crate::commands::support::OptionTemplate::ExecutionRouting],
        options: &[crate::commands::support::flag(
            "json",
            "json",
            "Emit machine-readable output.",
        )],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
