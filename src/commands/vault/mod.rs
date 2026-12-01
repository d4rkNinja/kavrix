pub(crate) mod list;
pub(crate) mod status;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("vault")
        .about("Select and inspect encrypted vaults.")
        .hide(true)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(list::command())
        .subcommand(status::command())
}
