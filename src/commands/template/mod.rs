pub(crate) mod create;
pub(crate) mod duplicate;
pub(crate) mod edit;
pub(crate) mod list;
pub(crate) mod remove;
pub(crate) mod show;
pub(crate) mod validate;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("template")
        .about("Inspect built-in credential templates.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(list::command())
        .subcommand(show::command())
        .subcommand(validate::command())
        .subcommand(create::command())
        .subcommand(edit::command())
        .subcommand(duplicate::command())
        .subcommand(remove::command())
}
