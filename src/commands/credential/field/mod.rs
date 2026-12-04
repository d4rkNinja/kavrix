pub(crate) mod add;
pub(crate) mod edit;
pub(crate) mod get;
pub(crate) mod list;
pub(crate) mod remove;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("field")
        .about("Manage typed fields on one credential.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(add::command())
        .subcommand(list::command())
        .subcommand(get::command())
        .subcommand(edit::command())
        .subcommand(remove::command())
}
