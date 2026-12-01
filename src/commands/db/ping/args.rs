//! Argument shape for `kavrix db ping`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "ping",
        about: "Check direct MongoDB connectivity without unlocking a vault.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::ProfileSelection],
        options: &[
            crate::commands::support::value(
                "datastore",
                "datastore",
                "type",
                "Encrypted datastore for ping: must be mongodb.",
            ),
            crate::commands::support::value(
                "data-file",
                "data-file",
                "path",
                "Encrypted local vault file path.",
            ),
            crate::commands::support::flag(
                "allow-insecure-transport",
                "allow-insecure-transport",
                "Explicitly permit unencrypted transport to a non-local MongoDB.",
            ),
            crate::commands::support::flag(
                "database-url-stdin",
                "database-url-stdin",
                "Read the MongoDB connection string from standard input.",
            ),
            crate::commands::support::value(
                "database",
                "database",
                "name",
                "MongoDB database name when it is not in the URI.",
            ),
            crate::commands::support::defaulted_value(
                "collection",
                "collection",
                "name",
                "MongoDB collection name.",
                "kavrix_vaults",
            ),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
