pub(crate) mod exec;
pub(crate) mod run;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("agent")
        .about("Run AI coding agents behind the local credential firewall.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(exec::command())
        .subcommand(run::command())
}
