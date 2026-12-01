pub(crate) mod add;
pub(crate) mod list;
pub(crate) mod remove;
pub(crate) mod show;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("note")
        .about("Manage encrypted notes attached to credential items.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(add::command())
        .subcommand(list::command())
        .subcommand(remove::command())
        .subcommand(show::command())
}
