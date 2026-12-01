pub(crate) mod create;
pub(crate) mod status;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("key")
        .about("Manage database-owner key files.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(create::command())
        .subcommand(status::command())
}
