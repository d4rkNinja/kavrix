pub(crate) mod health;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("doctor")
        .about("Inspect and repair local trust state.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(health::command())
}
