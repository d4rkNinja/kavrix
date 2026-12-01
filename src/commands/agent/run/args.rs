//! Argument shape for `kavrix agent run`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "run",
        about: "Start an agent process that must request credentials through Kavrix.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::ExecutionRouting],
        options: &[
            crate::commands::support::required_value(
                "agent",
                "agent",
                "name",
                "Agent entry in the project configuration file.",
            ),
            crate::commands::support::value("config", "config", "path", "Project file."),
            crate::commands::support::flag(
                "dry-run",
                "dry-run",
                "Validate project agent config and datastore binding without starting an agent.",
            ),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
        ],
        trailing: Some(crate::commands::support::TrailingSpec::optional("child")),
        usage: Some("[options] -- <executable> [args...]"),
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
