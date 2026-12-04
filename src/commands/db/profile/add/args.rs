//! Argument shape for `kavrix db profile add`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "add",
        about: "Add a datastore route without storing connection credentials.",
        hidden: false,
        positionals: &[crate::commands::support::PositionalSpec::required("id")],
        templates: &[crate::commands::support::OptionTemplate::ProfileConfig],
        options: &[
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
            crate::commands::support::required_value(
                "datastore",
                "datastore",
                "type",
                "Datastore type: mongodb or file.",
            ),
            crate::commands::support::value(
                "database-id",
                "database-id",
                "id",
                "Expected opaque database identifier after initialization.",
            ),
            crate::commands::support::value(
                "database",
                "database",
                "name",
                "MongoDB database routing name.",
            ),
            crate::commands::support::value(
                "database-collection",
                "database-collection",
                "name",
                "MongoDB database document collection.",
            ),
            crate::commands::support::value(
                "vault-collection",
                "vault-collection",
                "name",
                "MongoDB vault document collection.",
            ),
            crate::commands::support::value(
                "data-file",
                "data-file",
                "path",
                "Encrypted local database file path.",
            ),
            crate::commands::support::flag(
                "allow-insecure-transport",
                "allow-insecure-transport",
                "Explicitly permit unencrypted transport to a non-local MongoDB.",
            ),
            crate::commands::support::flag(
                "initialize",
                "initialize",
                "Initialize a new encrypted database for this profile instead of registering an existing database.",
            ),
            crate::commands::support::value(
                "recovery-file",
                "recovery-file",
                "path",
                "Protected recovery-kit path required with --initialize.",
            ),
            crate::commands::support::value(
                "vault-name",
                "vault-name",
                "name",
                "Display name for the first vault with --initialize.",
            ),
            crate::commands::support::required_value(
                "key-file",
                "key-file",
                "path",
                "Protected database-owner key file path.",
            ),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
