//! Argument shape for `kavrix credential move`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "move",
        about: "Move a credential to a folder or vault root.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required(
            "credential",
        )],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value(
                "folder",
                "folder",
                "folder",
                "Destination folder; omit with --root for vault root.",
            ),
            crate::commands::support::flag("root", "root", "Move to the vault root."),
            crate::commands::support::value(
                "credential-id",
                "credential-id",
                "id",
                "Credential id instead of name.",
            ),
            crate::commands::support::value(
                "expected-revision",
                "expected-revision",
                "number",
                "Credential revision precondition.",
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
