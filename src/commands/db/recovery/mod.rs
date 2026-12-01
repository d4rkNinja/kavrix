pub(crate) mod create;
pub(crate) mod revoke;
pub(crate) mod status;
#[path = "use/mod.rs"]
pub(crate) mod r#use;
pub(crate) mod verify;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("recovery")
        .about("Manage database-root recovery kits.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(create::command())
        .subcommand(revoke::command())
        .subcommand(status::command())
        .subcommand(r#use::command())
        .subcommand(verify::command())
}
