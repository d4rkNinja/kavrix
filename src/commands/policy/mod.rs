pub(crate) mod candidates;
pub(crate) mod check;
pub(crate) mod create;
pub(crate) mod diff;
pub(crate) mod explain;
pub(crate) mod import;
pub(crate) mod lint;
pub(crate) mod list;
pub(crate) mod mode;
pub(crate) mod remove;
pub(crate) mod show;
pub(crate) mod snapshot;
pub(crate) mod suggest;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("policy")
        .about("Manage stored credential permission policies.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(candidates::command())
        .subcommand(check::command())
        .subcommand(create::command())
        .subcommand(diff::command())
        .subcommand(explain::command())
        .subcommand(import::command())
        .subcommand(lint::command())
        .subcommand(list::command())
        .subcommand(mode::command())
        .subcommand(remove::command())
        .subcommand(show::command())
        .subcommand(snapshot::command())
        .subcommand(suggest::command())
}
