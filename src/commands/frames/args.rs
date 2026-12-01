//! Argument shape for `kavrix frames`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "frames",
        about: "Show exact stdin frame contracts for secret-reading commands.",
        hidden: true,
        positionals: &[],
        templates: &[],
        options: &[],
        trailing: Some(crate::commands::support::TrailingSpec::optional("command")),
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
