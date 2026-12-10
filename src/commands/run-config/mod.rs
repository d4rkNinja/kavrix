//! Reusable per-project run configuration commands.

pub(crate) mod create;
pub(crate) mod duplicate;
pub(crate) mod edit;
pub(crate) mod list;
pub(crate) mod remove;

/// Builds the run-configuration command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("run-config")
        .about("Manage reusable saved run configurations for a project.")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(list::command())
        .subcommand(create::command())
        .subcommand(edit::command())
        .subcommand(duplicate::command())
        .subcommand(remove::command())
}
