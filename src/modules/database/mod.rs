//! Database feature module: legacy-compatible encrypted database formats,
//! cryptography orchestration, and the storage port boundary.

mod service;

pub(crate) mod anchor;
pub mod crypto;
pub mod documents;
pub mod factory;
pub mod keyfile;
pub mod store;

pub(crate) use service::{DatabaseError, DatabaseErrorCategory, DatabaseService, DatabaseStatus};
