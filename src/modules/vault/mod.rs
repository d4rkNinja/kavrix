//! Vault feature module.

mod service;

pub mod payload;

pub(crate) use service::{
    DestroyConfirmationRequest, DestroyDatabasePlan, DestroyDatabaseReceipt, VaultMetadata,
    VaultService,
};
