//! Product project lifecycle module.

pub(crate) mod model;
mod run_configuration;
mod service;

pub(crate) use run_configuration::{
    RunConfigurationMutationReceipt, RunConfigurationPatch, RunConfigurationService,
    RunConfigurationSummary,
};
pub(crate) use service::{
    ProjectError, ProjectMutationReceipt, ProjectService, ProjectSummary, project_index,
};
