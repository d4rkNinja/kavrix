//! Argument shape for `kavrix template validate`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "validate",
        about: "Validate a credential draft without writing anything.",
        hidden: false,
        positionals: &[],
        templates: &[],
        options: &[
            crate::commands::support::flag(
                "definition-stdin",
                "definition-stdin",
                "Read a JSON draft definition as one protected stdin frame.",
            ),
            crate::commands::support::value(
                "template",
                "template",
                "id",
                "Built-in template id when the draft omits templateId.",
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
