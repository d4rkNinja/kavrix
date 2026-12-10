pub(crate) mod add;
pub(crate) mod copy;
pub(crate) mod create;
pub(crate) mod duplicate;
pub(crate) mod edit;
pub(crate) mod history;
pub(crate) mod list;
pub(crate) mod pin;
pub(crate) mod remove;
pub(crate) mod rename;
pub(crate) mod restore;
pub(crate) mod show;
pub(crate) mod unpin;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("note")
        .about("Manage standalone and credential-attached encrypted secure notes.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(add::command())
        .subcommand(copy::command())
        .subcommand(create::command())
        .subcommand(edit::command())
        .subcommand(rename::command())
        .subcommand(pin::command())
        .subcommand(unpin::command())
        .subcommand(list::command())
        .subcommand(remove::command())
        .subcommand(show::command())
        .subcommand(duplicate::command())
        .subcommand(restore::command())
        .subcommand(history::command())
}
