//! Argument shape for `kavrix migrate apply`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "apply",
        about: "Create a verified encrypted backup, then atomically migrate legacy organization metadata.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::required_value(
                "backup-file",
                "backup-file",
                "path",
                "Protected create-only destination for the verified encrypted migration backup.",
            ),
            crate::commands::support::flag(
                "confirm",
                "confirm",
                "Confirm the additive organization migration.",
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
