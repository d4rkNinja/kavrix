//! Argument shape for `kavrix generate`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "generate",
        about: "Generate a random secret locally.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::optional("name")],
        templates: &[crate::commands::support::OptionTemplate::TransferRouting],
        options: &[
            crate::commands::support::defaulted_value(
                "length",
                "length",
                "count",
                "Number of characters (8-1024).",
                "32",
            ),
            crate::commands::support::defaulted_value(
                "format",
                "format",
                "format",
                "Alphabet: password, hex, or base64url.",
                "password",
            ),
            crate::commands::support::flag(
                "no-lowercase",
                "no-lowercase",
                "Password format: omit lowercase letters.",
            ),
            crate::commands::support::flag(
                "no-uppercase",
                "no-uppercase",
                "Password format: omit uppercase letters.",
            ),
            crate::commands::support::flag(
                "no-digits",
                "no-digits",
                "Password format: omit digits.",
            ),
            crate::commands::support::flag(
                "no-symbols",
                "no-symbols",
                "Password format: omit symbols.",
            ),
            crate::commands::support::flag(
                "exclude-ambiguous",
                "exclude-ambiguous",
                "Omit look-alike characters.",
            ),
            crate::commands::support::flag(
                "reveal",
                "reveal",
                "Print the generated value to stdout instead of storing it.",
            ),
            crate::commands::support::flag(
                "overwrite",
                "overwrite",
                "Replace an existing credential with the generated value.",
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
