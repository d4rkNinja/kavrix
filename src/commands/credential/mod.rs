pub(crate) mod create;
pub(crate) mod duplicate;
pub(crate) mod edit;
pub(crate) mod field;
pub(crate) mod list;
pub(crate) mod r#move;
pub(crate) mod remove;
pub(crate) mod rename;
pub(crate) mod show;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("credential")
        .about("Manage credentials and their typed fields.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(create::command())
        .subcommand(list::command())
        .subcommand(r#move::command())
        .subcommand(show::command())
        .subcommand(edit::command())
        .subcommand(rename::command())
        .subcommand(duplicate::command())
        .subcommand(remove::command())
        .subcommand(field::command())
}
