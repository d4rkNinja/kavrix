//! Execution feature module.

pub(crate) mod process;
mod service;

pub(crate) use service::{
    ExecutionService, ManagedRunPreview, ManagedRunRequest, ManagedRunResult, ProjectRootResolver,
};
