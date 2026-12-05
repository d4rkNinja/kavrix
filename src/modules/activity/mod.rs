//! Usage and execution observability over the encrypted vault payload.

pub(crate) mod model;
mod service;

pub(crate) use service::{UsageListRequest, UsageService};
