//! `kavrix note copy` command folder.

pub(crate) mod args;
pub(crate) mod command;

pub(crate) use args::command;
pub(crate) use command::execute;
