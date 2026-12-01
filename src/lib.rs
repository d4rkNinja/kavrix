#![forbid(unsafe_code)]
//! Kavrix single-package modular monolith.
//!
//! The crate is internally layered, but it is distributed as exactly one
//! executable. Interfaces compose the same business services instead of
//! building parallel implementations.

pub mod bootstrap;
pub mod cli;
pub mod commands;
pub mod config;
pub mod core;
pub mod infrastructure;
pub mod modules;
pub mod presentation;
pub mod security;
pub mod shared;

/// Runs the CLI using process arguments.
pub fn run() -> std::process::ExitCode {
    let context = bootstrap::bootstrap();
    cli::run(std::env::args_os(), &context)
}
