//! Product project lifecycle module.

pub(crate) mod model;
mod service;

pub(crate) use service::{
    ProjectError, ProjectMutationReceipt, ProjectService, ProjectSummary, project_index,
};
