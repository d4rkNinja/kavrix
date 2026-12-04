#[path = "change-passphrase/mod.rs"]
pub(crate) mod change_passphrase;
pub(crate) mod copy;
pub(crate) mod rewrap;
pub(crate) mod share;
pub(crate) mod status;
pub(crate) mod verify;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("key")
        .about("Protected key-file lifecycle operations.")
        .hide(true)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(change_passphrase::command())
        .subcommand(copy::command())
        .subcommand(rewrap::command())
        .subcommand(share::command())
        .subcommand(status::command())
        .subcommand(verify::command())
}
