//! Feature business modules.
//!
//! Feature modules own reusable business operations. Interface adapters under
//! `commands/` invoke these services; they must not duplicate feature rules.

pub(crate) mod activity;
pub(crate) mod agent;
pub(crate) mod audit;
pub(crate) mod backup;
pub(crate) mod credential;
pub(crate) mod database;
pub(crate) mod environment;
pub(crate) mod execution;
pub(crate) mod grant;
pub(crate) mod key;
pub(crate) mod migration;
pub(crate) mod note;
pub(crate) mod onboarding;
pub(crate) mod policy;
pub(crate) mod profile;
pub(crate) mod project;
pub(crate) mod recovery;
pub(crate) mod security;
pub(crate) mod session;
pub(crate) mod transfer;
pub(crate) mod utility;
pub(crate) mod vault;
