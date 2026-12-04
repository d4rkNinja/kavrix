//! Argument shape for `kavrix note copy`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "copy",
        about: "Copy secure-note content to the clipboard with explicit authorization.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("title")],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value(
                "credential",
                "credential",
                "credential",
                "Credential scope for an attached note.",
            ),
            crate::commands::support::flag(
                "confirm",
                "confirm",
                "Confirm clipboard exposure of sensitive content non-interactively.",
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
