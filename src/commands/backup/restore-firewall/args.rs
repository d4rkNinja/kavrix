//! Argument shape for `kavrix backup restore-firewall`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "restore-firewall",
        about: "Restore policies and audit from a firewall backup after owner authentication.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::ExecutionRouting],
        options: &[
            crate::commands::support::required_value(
                "file",
                "file",
                "path",
                "Firewall backup archive.",
            ),
            crate::commands::support::flag(
                "overwrite",
                "overwrite",
                "Explicitly replace existing policies and discard active grants.",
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
