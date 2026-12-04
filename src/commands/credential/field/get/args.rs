//! Argument shape for `kavrix credential field get`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "get",
        about: "Read one field; sensitive values stay redacted.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("name"),
            crate::commands::support::PositionalSpec::required("key"),
        ],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::flag(
                "reveal",
                "reveal",
                "Print the authorized plaintext value.",
            ),
            crate::commands::support::flag("copy", "copy", "Copy the value to the OS clipboard."),
            crate::commands::support::flag(
                "yes",
                "yes",
                "Confirm clipboard copy of a sensitive field without an interactive prompt.",
            ),
            crate::commands::support::flag(
                "confirm",
                "confirm",
                "Confirm clipboard copy of a sensitive field without an interactive prompt.",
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
