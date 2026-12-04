pub(crate) mod crypto;
pub(crate) mod inspect;
pub(crate) mod integrity;
pub(crate) mod status;
pub(crate) mod verify;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("security")
        .about("Security inspection, cryptography information, and integrity verification.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(crypto::command())
        .subcommand(inspect::command())
        .subcommand(integrity::command())
        .subcommand(status::command())
        .subcommand(verify::command())
}
