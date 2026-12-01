pub(crate) mod enable;
pub(crate) mod revoke;
pub(crate) mod status;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("session")
        .about("Manage OS session unlock.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(enable::command())
        .subcommand(revoke::command())
        .subcommand(status::command())
}
