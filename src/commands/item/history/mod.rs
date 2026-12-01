pub(crate) mod list;
pub(crate) mod restore;
pub(crate) mod show;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("history")
        .about("List metadata for prior encrypted versions of a credential item.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(list::command())
        .subcommand(restore::command())
        .subcommand(show::command())
}
