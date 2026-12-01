pub(crate) mod create;
pub(crate) mod list;
pub(crate) mod revoke;
pub(crate) mod show;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("grant")
        .about("Issue, inspect, list, or revoke temporary consumable authorizations.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(create::command())
        .subcommand(list::command())
        .subcommand(revoke::command())
        .subcommand(show::command())
}
