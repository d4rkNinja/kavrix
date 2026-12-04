//! Argument shape for `kavrix credential duplicate`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "duplicate",
        about: "Duplicate a credential with explicit authorization.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("name"),
            crate::commands::support::PositionalSpec::required("new_name"),
        ],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::flag(
                "authorized",
                "authorized",
                "Explicitly authorize copying secret values.",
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
