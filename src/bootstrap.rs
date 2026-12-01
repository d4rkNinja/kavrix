//! Explicit application composition root.

use std::sync::Arc;

use crate::core::context::AppContext;
use crate::core::contracts::{FeatureArea, ServiceRegistry};
use crate::modules::{
    agent::AgentService, audit::AuditService, backup::BackupService, credential::CredentialService,
    database::DatabaseService, execution::ExecutionService, grant::GrantService,
    policy::PolicyService, profile::ProfileService, recovery::RecoveryService,
    session::SessionService, transfer::TransferService, utility::UtilityService,
    vault::VaultService,
};

macro_rules! composed_service {
    ($registry:expr, $area:expr, $service:ty) => {
        $registry.with_service($area, Arc::new(<$service>::new()))
    };
}

/// Builds the invocation-scoped application context.
///
/// Expensive services are intentionally not initialized eagerly. Phase 1
/// composition wires feature-owned fail-closed boundaries instead of
/// pretending that unmigrated security workflows are operational. No storage,
/// keychain, socket, file, process, or prompt is opened here.
#[must_use]
pub fn bootstrap() -> AppContext {
    let registry = ServiceRegistry::phase_one_deferred();
    let registry = composed_service!(registry, FeatureArea::Vault, VaultService);
    let registry = composed_service!(registry, FeatureArea::Credential, CredentialService);
    let registry = composed_service!(registry, FeatureArea::Profile, ProfileService);
    let registry = composed_service!(registry, FeatureArea::Policy, PolicyService);
    let registry = composed_service!(registry, FeatureArea::Grant, GrantService);
    let registry = composed_service!(registry, FeatureArea::Session, SessionService);
    let registry = composed_service!(registry, FeatureArea::Agent, AgentService);
    let registry = composed_service!(registry, FeatureArea::Execution, ExecutionService);
    let registry = composed_service!(registry, FeatureArea::Audit, AuditService);
    let registry = composed_service!(registry, FeatureArea::Backup, BackupService);
    let registry = composed_service!(registry, FeatureArea::Recovery, RecoveryService);
    let registry = composed_service!(registry, FeatureArea::Database, DatabaseService);
    let registry = composed_service!(registry, FeatureArea::Transfer, TransferService);
    let registry = composed_service!(registry, FeatureArea::Utility, UtilityService);
    AppContext::builder().with_services(registry).build()
}
