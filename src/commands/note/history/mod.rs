pub(crate) mod list;
pub(crate) mod restore;
pub(crate) mod show;

/// Non-executing `note history` group; each subcommand owns its route.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("history")
        .about("Inspect and restore secure-note version history.")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(list::command())
        .subcommand(show::command())
        .subcommand(restore::command())
}
