//! Argument shape for `kavrix key copy`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "copy",
        about: "Create another protected key file with the same vault binding.",
        hidden: true,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::KeyOnly],
        options: &[
            crate::commands::support::value(
                "output-key-file",
                "output-key-file",
                "path",
                "Destination protected key-file path.",
            ),
            crate::commands::support::value(
                "destination",
                "destination",
                "path",
                "Destination protected key-file path.",
            ),
            crate::commands::support::flag(
                "overwrite",
                "overwrite",
                "Replace an existing destination key file explicitly.",
            ),
            crate::commands::support::flag(
                "new-passphrase-stdin",
                "new-passphrase-stdin",
                "Read the destination key-file passphrase from standard input.",
            ),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
