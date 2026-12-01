pub(crate) mod get;
pub(crate) mod list;
pub(crate) mod remove;
pub(crate) mod set;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("field")
        .about("Manage schema-driven typed item fields.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(get::command())
        .subcommand(list::command())
        .subcommand(remove::command())
        .subcommand(set::command())
}
