pub(crate) mod archive;
pub(crate) mod env;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("import")
        .about("Guarded imports into a database vault.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(archive::command())
        .subcommand(env::command())
}
