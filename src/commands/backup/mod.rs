pub(crate) mod create;
pub(crate) mod restore;
#[path = "restore-firewall/mod.rs"]
pub(crate) mod restore_firewall;
pub(crate) mod verify;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("backup")
        .about("Passphrase-sealed backup of one local-file database container.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(create::command())
        .subcommand(restore::command())
        .subcommand(restore_firewall::command())
        .subcommand(verify::command())
}
