pub(crate) mod assign;
pub(crate) mod create;
pub(crate) mod edit;
pub(crate) mod list;
pub(crate) mod merge;
pub(crate) mod remove;
pub(crate) mod rename;
pub(crate) mod show;
pub(crate) mod unassign;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("tag")
        .about("Manage reusable encrypted credential tags.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(create::command())
        .subcommand(list::command())
        .subcommand(show::command())
        .subcommand(rename::command())
        .subcommand(edit::command())
        .subcommand(assign::command())
        .subcommand(unassign::command())
        .subcommand(merge::command())
        .subcommand(remove::command())
}
