//! Argument shape for `kavrix run`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "run",
        about: "Execute a command with selected credentials injected into its environment only.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::ExecutionRouting],
        options: &[
            crate::commands::support::repeated_value(
                "secret",
                "secret",
                "mapping",
                "Destination variable and credential name (MYSECRET=NAME).",
            ),
            crate::commands::support::value(
                "environment",
                "environment",
                "name",
                "Apply one project-file environment mapping set.",
            ),
            crate::commands::support::value(
                "config",
                "config",
                "path",
                "Non-secret project configuration file.",
            ),
            crate::commands::support::flag("no-config", "no-config", "Skip project configuration."),
            crate::commands::support::repeated_value(
                "policy",
                "policy",
                "id",
                "Require this stored or project policy for the child.",
            ),
            crate::commands::support::repeated_value(
                "grant",
                "grant",
                "ref",
                "Consume a temporary grant by id or credential name.",
            ),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
        ],
        trailing: Some(crate::commands::support::TrailingSpec::required("child")),
        usage: Some("[options] -- <executable> [args...]"),
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
