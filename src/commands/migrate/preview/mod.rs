//! `kavrix migrate preview` leaf command.

pub(crate) mod args;
pub(crate) mod command;

pub(crate) use args::command;
pub(crate) use command::execute;
