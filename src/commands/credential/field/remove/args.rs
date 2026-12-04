//! Argument shape for `kavrix credential field remove`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "remove",
        about: "Archive one custom field and its value.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("name"),
            crate::commands::support::PositionalSpec::required("key"),
        ],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::flag(
                "confirm",
                "confirm",
                "Confirm field removal without an interactive prompt.",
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
