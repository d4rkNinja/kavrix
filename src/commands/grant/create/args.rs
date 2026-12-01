//! Argument shape for `kavrix grant create`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "create",
        about: "Issue one temporary authorization for a credential.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("secret")],
        templates: &[crate::commands::support::OptionTemplate::ExecutionRouting],
        options: &[
            crate::commands::support::repeated_value(
                "operation",
                "operation",
                "json",
                "Exact allowed command and args vector; repeatable.",
            ),
            crate::commands::support::repeated_value(
                "command",
                "command",
                "name",
                "Allowed executable; repeatable.",
            ),
            crate::commands::support::repeated_value(
                "hash",
                "hash",
                "pin",
                "Executable pin (COMMAND=SHA256HEX); repeatable.",
            ),
            crate::commands::support::value(
                "env",
                "env",
                "variable",
                "Destination variable injected on use.",
            ),
            crate::commands::support::value("ttl", "ttl", "duration", "Grant validity window."),
            crate::commands::support::positive_value(
                "max-uses",
                "max-uses",
                "count",
                "Maximum uses before exhaustion.",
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
