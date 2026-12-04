#[path = "change-passphrase/mod.rs"]
pub(crate) mod change_passphrase;
pub(crate) mod recover;
pub(crate) mod status;
pub(crate) mod verify;

/// Builds the public authentication lifecycle command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("auth")
        .about("Authentication and recovery lifecycle operations.")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(status::command())
        .subcommand(verify::command())
        .subcommand(change_passphrase::command())
        .subcommand(recover::command())
}
