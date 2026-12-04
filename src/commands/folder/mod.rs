pub(crate) mod create;
pub(crate) mod edit;
pub(crate) mod list;
pub(crate) mod r#move;
pub(crate) mod remove;
pub(crate) mod rename;
pub(crate) mod show;
pub(crate) mod tree;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("folder")
        .about("Manage optional encrypted folder organization.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(create::command())
        .subcommand(list::command())
        .subcommand(tree::command())
        .subcommand(show::command())
        .subcommand(rename::command())
        .subcommand(edit::command())
        .subcommand(r#move::command())
        .subcommand(remove::command())
}
