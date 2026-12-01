//! Argument shape for `kavrix db migrate`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "migrate",
        about: "Copy one legacy version 2 vault into an existing database.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::ProfileConfig],
        options: &[
            crate::commands::support::required_value(
                "source-profile",
                "source-profile",
                "id",
                "Legacy version 2 datastore profile.",
            ),
            crate::commands::support::required_value(
                "destination-profile",
                "destination-profile",
                "id",
                "Bound database profile.",
            ),
            crate::commands::support::required_value(
                "source-vault",
                "source-vault",
                "id",
                "Legacy source vault identifier.",
            ),
            crate::commands::support::flag(
                "initialize",
                "initialize",
                "Explicitly initialize an unbound file destination profile.",
            ),
            crate::commands::support::flag(
                "secrets-stdin",
                "secrets-stdin",
                "Read every migration secret from exact stdin frames.",
            ),
            crate::commands::support::flag(
                "allow-insecure-transport",
                "allow-insecure-transport",
                "Explicitly permit unencrypted transport to a non-local MongoDB.",
            ),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
