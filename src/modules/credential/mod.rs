//! Credential feature module.

pub(crate) mod clipboard;
pub(crate) mod domain;
pub(crate) mod folders;
pub(crate) mod history;
pub(crate) mod legacy;
pub(crate) mod organization;
pub(crate) mod service;
pub(crate) mod tags;
pub(crate) mod templates;

pub(crate) use service::CredentialService;
