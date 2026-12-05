pub(crate) mod list;
pub(crate) mod show;
pub(crate) mod stats;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("usage")
        .about("Inspect redacted usage and execution observability records.")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(list::command())
        .subcommand(stats::command())
        .subcommand(show::command())
}
