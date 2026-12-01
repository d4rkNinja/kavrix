pub(crate) mod create;
pub(crate) mod list;
pub(crate) mod remove;
pub(crate) mod rename;
pub(crate) mod status;
#[path = "use/mod.rs"]
pub(crate) mod r#use;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("vault")
        .about("Manage vaults in an encrypted database.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(create::command())
        .subcommand(list::command())
        .subcommand(remove::command())
        .subcommand(rename::command())
        .subcommand(status::command())
        .subcommand(r#use::command())
}
