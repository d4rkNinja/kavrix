//! Argument shape for `kavrix env import`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "import",
        about: "Import a dotenv file into an environment.",
        hidden: false,
        positionals: &[
            crate::commands::support::PositionalSpec::required("project"),
            crate::commands::support::PositionalSpec::required("environment"),
            crate::commands::support::PositionalSpec::required("file"),
        ],
        templates: &[crate::commands::support::OptionTemplate::StructuredDatabase],
        options: &[
            crate::commands::support::value(
                "on-conflict",
                "on-conflict",
                "mode",
                "Conflict behavior: reject, skip, or replace.",
            ),
            crate::commands::support::value(
                "only",
                "only",
                "names",
                "Comma-separated variable names to import (selective import); conflicts among them still follow --on-conflict.",
            ),
            crate::commands::support::flag("dry-run", "dry-run", "Preview without mutation."),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
