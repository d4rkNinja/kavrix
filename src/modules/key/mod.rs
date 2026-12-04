//! Encryption key lifecycle feature module.

mod service;

pub(crate) use service::{
    KeyContextRequest, KeyError, KeyErrorCategory, KeyOperationReceipt, KeyService, KeyStatus,
    KeyVerification,
};
