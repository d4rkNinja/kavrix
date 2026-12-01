pub(crate) mod args;
pub(crate) mod command;
pub(crate) mod health;

/// Builds this executable command and its executable subcommands.
pub(crate) fn command() -> clap::Command {
    args::command().subcommand(health::command())
}

pub(crate) use command::execute;
