pub(crate) mod create;
pub(crate) mod list;
pub(crate) mod remove;
pub(crate) mod rename;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("context")
        .about("Manage project contexts in a database vault.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(create::command())
        .subcommand(list::command())
        .subcommand(remove::command())
        .subcommand(rename::command())
}
