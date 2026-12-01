pub(crate) mod doctor;
pub(crate) mod init;
pub(crate) mod key;
pub(crate) mod migrate;
pub(crate) mod ping;
pub(crate) mod profile;
pub(crate) mod recovery;
pub(crate) mod status;
pub(crate) mod vault;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("db")
        .about("Advanced: databases, profiles, vaults, owner keys, recovery kits, and migration.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(doctor::command())
        .subcommand(init::command())
        .subcommand(key::command())
        .subcommand(migrate::command())
        .subcommand(ping::command())
        .subcommand(profile::command())
        .subcommand(recovery::command())
        .subcommand(status::command())
        .subcommand(vault::command())
}
