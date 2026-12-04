//! Argument shape for `kavrix folder list`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "list",
        about: "List folders.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value(
                "parent",
                "parent",
                "folder",
                "List children of this folder.",
            ),
            crate::commands::support::flag("root", "root", "List root folders."),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
