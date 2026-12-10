pub(crate) mod create;
#[path = "default-env/mod.rs"]
pub(crate) mod default_env;
pub(crate) mod duplicate;
pub(crate) mod edit;
pub(crate) mod init;
pub(crate) mod list;
pub(crate) mod remove;
pub(crate) mod rename;
pub(crate) mod root;
pub(crate) mod show;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("project")
        .about("Manage vault projects and project workspaces.")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(create::command())
        .subcommand(init::command())
        .subcommand(list::command())
        .subcommand(show::command())
        .subcommand(edit::command())
        .subcommand(rename::command())
        .subcommand(remove::command())
        .subcommand(duplicate::command())
        .subcommand(default_env::command())
        .subcommand(root::command())
}
