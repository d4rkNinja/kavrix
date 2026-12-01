//! Argument shape for `kavrix field get`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "get",
        about: "Read one field; sensitive values are redacted unless explicitly authorized.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("name")],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::required_value(
                "context",
                "context",
                "name",
                "Project context name.",
            ),
            crate::commands::support::required_value(
                "service",
                "service",
                "name",
                "Service/group name.",
            ),
            crate::commands::support::required_value(
                "item",
                "item",
                "title",
                "Credential item title.",
            ),
            crate::commands::support::flag(
                "reveal",
                "reveal",
                "Request an authorized plaintext field value.",
            ),
            crate::commands::support::flag(
                "reveal-base64",
                "reveal-base64",
                "Request an authorized exact base64 field value.",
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
