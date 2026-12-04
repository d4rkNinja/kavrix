//! Profile feature module.

pub(crate) mod access;
mod service;

pub mod registry;

pub(crate) use service::{
    ProfileError, ProfileErrorCategory, ProfileService, ProfileStorageInput, ProfileSummary,
    RegisterProfileRequest,
};
