//! Argument shape for `kavrix credential show`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "show",
        about: "Show one credential, masked by default.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::optional("name")],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value(
                "id",
                "id",
                "id",
                "Address the credential by opaque id instead of name.",
            ),
            crate::commands::support::flag(
                "reveal",
                "reveal",
                "Explicitly print the decrypted primary value to stdout.",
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
