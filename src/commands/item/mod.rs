pub(crate) mod create;
pub(crate) mod history;
pub(crate) mod list;
pub(crate) mod remove;
pub(crate) mod rename;
pub(crate) mod show;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("item")
        .about("Manage credential items inside a service.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(create::command())
        .subcommand(history::command())
        .subcommand(list::command())
        .subcommand(remove::command())
        .subcommand(rename::command())
        .subcommand(show::command())
}
