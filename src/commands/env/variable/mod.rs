pub(crate) mod add;
pub(crate) mod remove;
pub(crate) mod update;

/// Builds the environment-variable command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("variable")
        .about("Manage variables in one dynamic project environment.")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(add::command())
        .subcommand(update::command())
        .subcommand(remove::command())
}
