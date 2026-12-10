//! Machine-local project root mapping commands.

pub(crate) mod clear;
pub(crate) mod set;
pub(crate) mod show;

/// Builds the project-root command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("root")
        .about("Manage the machine-local directory a project lives in (never stored in the vault).")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(show::command())
        .subcommand(set::command())
        .subcommand(clear::command())
}
