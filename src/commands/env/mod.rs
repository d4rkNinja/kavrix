pub(crate) mod clone;
pub(crate) mod compare;
pub(crate) mod create;
pub(crate) mod edit;
pub(crate) mod import;
pub(crate) mod list;
pub(crate) mod remove;
pub(crate) mod rename;
pub(crate) mod show;
pub(crate) mod validate;
pub(crate) mod variable;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("env")
        .about("Manage dynamic project environments and variables.")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(create::command())
        .subcommand(list::command())
        .subcommand(show::command())
        .subcommand(edit::command())
        .subcommand(rename::command())
        .subcommand(remove::command())
        .subcommand(clone::command())
        .subcommand(validate::command())
        .subcommand(compare::command())
        .subcommand(import::command())
        .subcommand(variable::command())
}
