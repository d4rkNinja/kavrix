//! Argument shape for `kavrix tag unassign`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "unassign",
        about: "Remove tags from a credential.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("credential"),
            crate::commands::support::PositionalSpec::required("tag"),
        ],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::repeated_value(
                "extra-tag",
                "tag",
                "tag",
                "Additional tag to include in the same atomic operation.",
            ),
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
