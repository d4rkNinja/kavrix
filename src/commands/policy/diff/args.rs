//! Argument shape for `kavrix policy diff`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "diff",
        about: "Preview the semantic change before replacing a policy.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("id")],
        templates: &[crate::commands::support::OptionTemplate::ExecutionRouting],
        options: &[
            crate::commands::support::value(
                "secret",
                "secret",
                "name",
                "Credential this policy protects.",
            ),
            crate::commands::support::repeated_value(
                "operation",
                "operation",
                "json",
                "Exact allowed operation; repeatable, no secret values.",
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
                "Destination variable when used through grants or agents.",
            ),
            crate::commands::support::flag(
                "reveal",
                "reveal",
                "Explicitly allow plaintext reveal of this credential.",
            ),
            crate::commands::support::flag("deny", "deny", "Forbid every use of this credential."),
            crate::commands::support::value(
                "ttl",
                "ttl",
                "duration",
                "Maximum execution window per use.",
            ),
            crate::commands::support::value(
                "workdir",
                "workdir",
                "path",
                "Restrict use to invocations inside this directory subtree.",
            ),
            crate::commands::support::positive_value(
                "max-uses",
                "max-uses",
                "count",
                "Maximum uses when issued as a grant.",
            ),
            crate::commands::support::OptionSpec::OptionalValue {
                id: "require-confirmation",
                long: "require-confirmation",
                value_name: "spec",
                help: "Ask before use: flag alone always asks; comma list asks on first-argument match.",
            },
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
