//! Dynamic project environment lifecycle, import, comparison, and resolution.

pub(crate) mod dotenv;
mod service;

pub(crate) use service::{
    DotenvConflictStrategy, EnvironmentMutationReceipt, EnvironmentService, EnvironmentSummary,
    EnvironmentVariableDetails, EnvironmentVariableInput, EnvironmentVariableSourceInput,
    EnvironmentVariableUpdate, ExecutionConflictStrategy, MAX_BATCH_VARIABLES,
};
