//! Argument shape for `kavrix add`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "add",
        about: "Encrypt and store one secret.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("name")],
        templates: &[
            crate::commands::support::OptionTemplate::LegacyDatabase,
            crate::commands::support::OptionTemplate::LegacyKey,
        ],
        options: &[
            crate::commands::support::flag(
                "value-stdin",
                "value-stdin",
                "Read the credential value from standard input.",
            ),
            crate::commands::support::flag(
                "value-stdin-base64",
                "value-stdin-base64",
                "Read one base64-encoded credential value frame from standard input.",
            ),
            crate::commands::support::flag(
                "overwrite",
                "overwrite",
                "Replace an existing credential explicitly.",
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
