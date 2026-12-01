pub(crate) mod add;
pub(crate) mod list;
pub(crate) mod remove;
pub(crate) mod status;
#[path = "use/mod.rs"]
pub(crate) mod r#use;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("profile")
        .about("Manage protected non-secret datastore routing profiles.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(add::command())
        .subcommand(list::command())
        .subcommand(remove::command())
        .subcommand(status::command())
        .subcommand(r#use::command())
}
