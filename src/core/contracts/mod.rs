//! Service contracts crossing from CLI dispatch into feature modules.

use std::any::Any;
use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::core::context::AppContext;
use crate::core::errors::AppError;
use crate::core::types::{ArgumentPresence, CommandPath};

/// Machine-local project-root storage failure. Messages are operator-safe
/// statics; the category maps to the interface error vocabulary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProjectRootStoreError {
    #[error("project root mappings file is malformed or from a newer version")]
    Malformed,
    #[error("project root mappings file is unsafe")]
    Unsafe,
    #[error("project root must be an existing absolute directory")]
    NotDirectory,
    #[error("project root identifiers are invalid")]
    InvalidIdentifiers,
    #[error("project root mappings could not be read or written")]
    Unavailable,
}

impl ProjectRootStoreError {
    /// IPC-style category for interface mapping.
    #[must_use]
    pub fn category(self) -> &'static str {
        match self {
            Self::Malformed | Self::Unsafe | Self::Unavailable => "internal",
            Self::NotDirectory | Self::InvalidIdentifiers => "validation",
        }
    }
}

/// Machine-local absolute project roots, keyed by
/// `(profileId, vaultId, projectId)`. Vaults store only portable relative
/// segments; the mapping itself never enters the vault and holds no
/// secrets. Implemented by infrastructure adapters over protected storage;
/// consumed through this contract so interface adapters never depend on
/// concrete infrastructure types.
pub trait ProjectRootStore: Send + Sync {
    /// Returns the mapped root for one triple, or `None` when unmapped.
    fn project_root(&self, profile_id: &str, vault_id: &str, project_id: &str) -> Option<PathBuf>;
    /// Records the absolute root for one project on this machine.
    ///
    /// # Errors
    /// Returns a category-tagged store error on invalid input or failure.
    fn set_project_root(
        &self,
        profile_id: &str,
        vault_id: &str,
        project_id: &str,
        root: &Path,
    ) -> Result<(), ProjectRootStoreError>;
    /// Removes the local root mapping for one project, if present.
    ///
    /// # Errors
    /// Returns a category-tagged store error on invalid input or failure.
    fn clear_project_root(
        &self,
        profile_id: &str,
        vault_id: &str,
        project_id: &str,
    ) -> Result<(), ProjectRootStoreError>;
}

/// Feature service families used by the composition root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FeatureArea {
    /// Encrypted vault catalog and vault lifecycle operations.
    Vault,
    /// Flat and structured credential operations.
    Credential,
    /// Non-secret datastore profile routing.
    Profile,
    /// Stored authorization policies.
    Policy,
    /// Temporary consumable grants.
    Grant,
    /// OS-backed session unlock lifecycle.
    Session,
    /// Agent broker and agent execution operations.
    Agent,
    /// Scoped secret-bearing process execution.
    Execution,
    /// Security audit queries.
    Audit,
    /// Database backup operations.
    Backup,
    /// Recovery kits and protected key lifecycle operations.
    Recovery,
    /// Database container administration and migration.
    Database,
    /// Encryption key lifecycle operations.
    Key,
    /// Security inspection and integrity verification.
    Security,
    /// Import, export, and archive transfer operations.
    Transfer,
    /// Diagnostics, terminal interfaces, self-update, and reference output.
    Utility,
}

impl FeatureArea {
    /// Every feature family represented in the Phase 1 service registry.
    pub const ALL: [Self; 16] = [
        Self::Vault,
        Self::Credential,
        Self::Profile,
        Self::Policy,
        Self::Grant,
        Self::Session,
        Self::Agent,
        Self::Execution,
        Self::Audit,
        Self::Backup,
        Self::Recovery,
        Self::Database,
        Self::Key,
        Self::Security,
        Self::Transfer,
        Self::Utility,
    ];
}

/// Secret-free invocation passed across the service boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandInvocation {
    path: CommandPath,
    argument_presence: ArgumentPresence,
    json_requested: bool,
}

impl CommandInvocation {
    /// Creates an invocation summary.
    #[must_use]
    pub fn new(
        path: CommandPath,
        argument_presence: ArgumentPresence,
        json_requested: bool,
    ) -> Self {
        Self {
            path,
            argument_presence,
            json_requested,
        }
    }

    /// Canonical command path.
    #[must_use]
    pub fn path(&self) -> &CommandPath {
        &self.path
    }

    /// Secret-free argument presence metadata.
    #[must_use]
    pub fn argument_presence(&self) -> &ArgumentPresence {
        &self.argument_presence
    }

    /// Whether the raw invocation requested JSON before the `--` boundary.
    #[must_use]
    pub fn json_requested(&self) -> bool {
        self.json_requested
    }
}

/// Successful command result. Phase 1 services are not expected to produce
/// this value; it exists so future implementations have an explicit contract
/// instead of printing directly from business logic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutcome {
    exit_code: u8,
    stdout: Option<String>,
}

impl CommandOutcome {
    /// Successful silent outcome.
    #[must_use]
    pub fn silent() -> Self {
        Self {
            exit_code: 0,
            stdout: None,
        }
    }

    /// Child-mirroring outcome with an explicit process exit code.
    #[must_use]
    pub fn with_exit_code(exit_code: u8, stdout: Option<String>) -> Self {
        Self { exit_code, stdout }
    }

    /// Successful outcome with sanitized human or machine output supplied by
    /// the presentation layer.
    #[must_use]
    pub fn with_stdout(stdout: impl Into<String>) -> Self {
        Self {
            exit_code: 0,
            stdout: Some(stdout.into()),
        }
    }

    /// Process exit code. Future supervised executions may mirror child codes.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        self.exit_code
    }

    /// Optional stdout payload.
    #[must_use]
    pub fn stdout(&self) -> Option<&str> {
        self.stdout.as_deref()
    }
}

/// Feature service boundary. Implementations receive the invocation-scoped
/// composition root explicitly; there is no global mutable service locator.
pub trait FeatureService: Send + Sync {
    /// Executes one already parsed command invocation.
    ///
    /// Implementations must return typed errors rather than print directly,
    /// fabricate success, or panic for expected validation failures.
    ///
    /// # Errors
    /// Returns a typed application error for validation, authorization,
    /// infrastructure, lifecycle, or explicit unimplemented-command failure.
    fn execute(
        &self,
        invocation: &CommandInvocation,
        context: &AppContext,
    ) -> Result<CommandOutcome, AppError>;
}

/// Phase 1 truth-preserving service implementation.
///
/// This is intentionally not an empty success path: every execution returns a
/// typed `UNIMPLEMENTED` failure with exit code 1. It exists only because the
/// command surface must be registered before business workflows are migrated.
pub struct DeferredFeatureService {
    area: FeatureArea,
}

impl DeferredFeatureService {
    /// Creates a deferred service for one feature area.
    #[must_use]
    pub fn new(area: FeatureArea) -> Self {
        Self { area }
    }

    /// Feature area represented by this boundary.
    #[must_use]
    pub fn area(&self) -> FeatureArea {
        self.area
    }
}

impl fmt::Debug for DeferredFeatureService {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeferredFeatureService")
            .field("area", &self.area)
            .finish()
    }
}

impl FeatureService for DeferredFeatureService {
    fn execute(
        &self,
        invocation: &CommandInvocation,
        context: &AppContext,
    ) -> Result<CommandOutcome, AppError> {
        if !context.lifecycle().phase().permits_feature_start() {
            return Err(AppError::unclassified(
                "Application lifecycle does not permit starting a feature operation.",
            ));
        }
        Err(AppError::unimplemented_command(invocation.path()))
    }
}

/// Launches the desktop presentation process in-process when explicitly
/// requested. The trait is owned by core so command adapters remain independent
/// of Tauri and other concrete infrastructure.
pub trait DesktopLauncher: Send + Sync {
    /// Launches the desktop application and blocks until it exits.
    ///
    /// # Errors
    /// Returns a typed application error when the desktop runtime fails.
    fn launch(&self) -> Result<(), AppError>;
}

/// Injectable immutable registry of feature services.
#[derive(Clone)]
pub struct ServiceRegistry {
    services: BTreeMap<FeatureArea, Arc<dyn FeatureService>>,
    onboarding_service: Option<Arc<dyn Any + Send + Sync>>,
    credential_service: Option<Arc<dyn Any + Send + Sync>>,
    folder_service: Option<Arc<dyn Any + Send + Sync>>,
    tag_service: Option<Arc<dyn Any + Send + Sync>>,
    note_service: Option<Arc<dyn Any + Send + Sync>>,
    profile_service: Option<Arc<dyn Any + Send + Sync>>,
    database_service: Option<Arc<dyn Any + Send + Sync>>,
    vault_service: Option<Arc<dyn Any + Send + Sync>>,
    key_service: Option<Arc<dyn Any + Send + Sync>>,
    security_service: Option<Arc<dyn Any + Send + Sync>>,
    project_service: Option<Arc<dyn Any + Send + Sync>>,
    environment_service: Option<Arc<dyn Any + Send + Sync>>,
    run_configuration_service: Option<Arc<dyn Any + Send + Sync>>,
    project_roots: Option<Arc<dyn Any + Send + Sync>>,
    project_root_store_slot: Option<Arc<dyn ProjectRootStore>>,
    usage_service: Option<Arc<dyn Any + Send + Sync>>,
    execution_service: Option<Arc<dyn Any + Send + Sync>>,
    migration_service: Option<Arc<dyn Any + Send + Sync>>,
    desktop_launcher: Option<Arc<dyn DesktopLauncher>>,
}

impl ServiceRegistry {
    /// Creates a registry whose every area returns the explicit Phase 1 typed
    /// unimplemented failure.
    #[must_use]
    pub fn phase_one_deferred() -> Self {
        let mut services = BTreeMap::new();
        for area in FeatureArea::ALL {
            services.insert(
                area,
                Arc::new(DeferredFeatureService::new(area)) as Arc<dyn FeatureService>,
            );
        }
        Self {
            services,
            onboarding_service: None,
            credential_service: None,
            folder_service: None,
            tag_service: None,
            note_service: None,
            profile_service: None,
            database_service: None,
            vault_service: None,
            key_service: None,
            security_service: None,
            project_service: None,
            environment_service: None,
            run_configuration_service: None,
            project_roots: None,
            project_root_store_slot: None,
            usage_service: None,
            execution_service: None,
            migration_service: None,
            desktop_launcher: None,
        }
    }

    /// Returns a registry with one service replaced. This is the injection
    /// point used by tests and future real feature modules.
    #[must_use]
    pub fn with_service(mut self, area: FeatureArea, service: Arc<dyn FeatureService>) -> Self {
        self.services.insert(area, service);
        self
    }

    /// Injects the dedicated typed onboarding service. Onboarding is
    /// secret-bearing and cannot use the intentionally secret-free generic
    /// [`CommandInvocation`] boundary, so composition exposes it through this
    /// narrow type-checked extension rather than through global state.
    #[must_use]
    pub fn with_onboarding_service<T>(mut self, service: Arc<T>) -> Self
    where
        T: Send + Sync + 'static,
    {
        self.onboarding_service = Some(service);
        self
    }

    /// Returns the typed onboarding service when the composition root supplied
    /// the exact implementation type requested by an interface adapter.
    ///
    /// # Errors
    /// Returns an internal application error when onboarding was not composed
    /// or the interface requested the wrong service type.
    pub fn onboarding_service<T>(&self) -> Result<Arc<T>, AppError>
    where
        T: Send + Sync + 'static,
    {
        self.onboarding_service
            .clone()
            .and_then(|service| service.downcast::<T>().ok())
            .ok_or_else(|| AppError::internal("The onboarding service is not composed."))
    }

    /// Injects the dedicated typed credential service. Credential operations
    /// are secret-bearing and therefore use the same narrow type-checked
    /// composition pattern as onboarding rather than the secret-free generic
    /// command invocation boundary.
    #[must_use]
    pub fn with_credential_service<T>(mut self, service: Arc<T>) -> Self
    where
        T: Send + Sync + 'static,
    {
        self.credential_service = Some(service);
        self
    }

    /// Returns the typed credential service when composition supplied the
    /// exact implementation type requested by an interface adapter.
    ///
    /// # Errors
    /// Returns an internal application error when credentials were not composed
    /// or the interface requested the wrong service type.
    pub fn credential_service<T>(&self) -> Result<Arc<T>, AppError>
    where
        T: Send + Sync + 'static,
    {
        self.credential_service
            .clone()
            .and_then(|service| service.downcast::<T>().ok())
            .ok_or_else(|| AppError::internal("The credential service is not composed."))
    }

    /// Injects the typed folder service.
    #[must_use]
    pub fn with_folder_service<T>(mut self, service: Arc<T>) -> Self
    where
        T: Send + Sync + 'static,
    {
        self.folder_service = Some(service);
        self
    }

    /// Returns the typed folder service.
    ///
    /// # Errors
    /// Returns an internal error when the exact service type was not composed.
    pub fn folder_service<T>(&self) -> Result<Arc<T>, AppError>
    where
        T: Send + Sync + 'static,
    {
        self.folder_service
            .clone()
            .and_then(|service| service.downcast::<T>().ok())
            .ok_or_else(|| AppError::internal("The folder service is not composed."))
    }

    /// Injects the typed tag service.
    #[must_use]
    pub fn with_tag_service<T>(mut self, service: Arc<T>) -> Self
    where
        T: Send + Sync + 'static,
    {
        self.tag_service = Some(service);
        self
    }

    /// Returns the typed tag service.
    ///
    /// # Errors
    /// Returns an internal error when the exact service type was not composed.
    pub fn tag_service<T>(&self) -> Result<Arc<T>, AppError>
    where
        T: Send + Sync + 'static,
    {
        self.tag_service
            .clone()
            .and_then(|service| service.downcast::<T>().ok())
            .ok_or_else(|| AppError::internal("The tag service is not composed."))
    }

    /// Injects the typed note service.
    #[must_use]
    pub fn with_note_service<T>(mut self, service: Arc<T>) -> Self
    where
        T: Send + Sync + 'static,
    {
        self.note_service = Some(service);
        self
    }

    /// Returns the typed note service.
    ///
    /// # Errors
    /// Returns an internal error when the exact service type was not composed.
    pub fn note_service<T>(&self) -> Result<Arc<T>, AppError>
    where
        T: Send + Sync + 'static,
    {
        self.note_service
            .clone()
            .and_then(|service| service.downcast::<T>().ok())
            .ok_or_else(|| AppError::internal("The note service is not composed."))
    }

    /// Injects the typed migration service.
    #[must_use]
    pub fn with_migration_service<T>(mut self, service: Arc<T>) -> Self
    where
        T: Send + Sync + 'static,
    {
        self.migration_service = Some(service);
        self
    }

    /// Returns the typed migration service.
    ///
    /// # Errors
    /// Returns an internal error when the exact service type was not composed.
    pub fn migration_service<T>(&self) -> Result<Arc<T>, AppError>
    where
        T: Send + Sync + 'static,
    {
        self.migration_service
            .clone()
            .and_then(|service| service.downcast::<T>().ok())
            .ok_or_else(|| AppError::internal("The migration service is not composed."))
    }

    /// Injects the typed profile service.
    #[must_use]
    pub fn with_profile_service<T>(mut self, service: Arc<T>) -> Self
    where
        T: Send + Sync + 'static,
    {
        self.profile_service = Some(service);
        self
    }

    /// Returns the typed profile service.
    ///
    /// # Errors
    /// Returns an internal error when the exact service type was not composed.
    pub fn profile_service<T>(&self) -> Result<Arc<T>, AppError>
    where
        T: Send + Sync + 'static,
    {
        self.profile_service
            .clone()
            .and_then(|service| service.downcast::<T>().ok())
            .ok_or_else(|| AppError::internal("The profile service is not composed."))
    }

    /// Injects the typed vault service.
    #[must_use]
    pub fn with_vault_service<T>(mut self, service: Arc<T>) -> Self
    where
        T: Send + Sync + 'static,
    {
        self.vault_service = Some(service);
        self
    }

    /// Returns the typed vault service.
    ///
    /// # Errors
    /// Returns an internal error when the exact service type was not composed.
    pub fn vault_service<T>(&self) -> Result<Arc<T>, AppError>
    where
        T: Send + Sync + 'static,
    {
        self.vault_service
            .clone()
            .and_then(|service| service.downcast::<T>().ok())
            .ok_or_else(|| AppError::internal("The vault service is not composed."))
    }

    /// Injects the typed database service.
    #[must_use]
    pub fn with_database_service<T>(mut self, service: Arc<T>) -> Self
    where
        T: Send + Sync + 'static,
    {
        self.database_service = Some(service);
        self
    }

    /// Returns the typed database service.
    ///
    /// # Errors
    /// Returns an internal error when the exact service type was not composed.
    pub fn database_service<T>(&self) -> Result<Arc<T>, AppError>
    where
        T: Send + Sync + 'static,
    {
        self.database_service
            .clone()
            .and_then(|service| service.downcast::<T>().ok())
            .ok_or_else(|| AppError::internal("The database service is not composed."))
    }

    /// Injects the typed key lifecycle service.
    #[must_use]
    pub fn with_key_service<T>(mut self, service: Arc<T>) -> Self
    where
        T: Send + Sync + 'static,
    {
        self.key_service = Some(service);
        self
    }

    /// Returns the typed key lifecycle service.
    ///
    /// # Errors
    /// Returns an internal error when the exact service type was not composed.
    pub fn key_service<T>(&self) -> Result<Arc<T>, AppError>
    where
        T: Send + Sync + 'static,
    {
        self.key_service
            .clone()
            .and_then(|service| service.downcast::<T>().ok())
            .ok_or_else(|| AppError::internal("The key lifecycle service is not composed."))
    }

    /// Injects the typed security inspection service.
    #[must_use]
    pub fn with_security_service<T>(mut self, service: Arc<T>) -> Self
    where
        T: Send + Sync + 'static,
    {
        self.security_service = Some(service);
        self
    }

    /// Returns the typed security inspection service.
    ///
    /// # Errors
    /// Returns an internal error when the exact service type was not composed.
    pub fn security_service<T>(&self) -> Result<Arc<T>, AppError>
    where
        T: Send + Sync + 'static,
    {
        self.security_service
            .clone()
            .and_then(|service| service.downcast::<T>().ok())
            .ok_or_else(|| AppError::internal("The security service is not composed."))
    }

    /// Injects the typed project service.
    #[must_use]
    pub fn with_project_service<T>(mut self, service: Arc<T>) -> Self
    where
        T: Send + Sync + 'static,
    {
        self.project_service = Some(service);
        self
    }

    /// Returns the typed project service.
    ///
    /// # Errors
    /// Returns an internal error when the exact service type was not composed.
    pub fn project_service<T>(&self) -> Result<Arc<T>, AppError>
    where
        T: Send + Sync + 'static,
    {
        self.project_service
            .clone()
            .and_then(|service| service.downcast::<T>().ok())
            .ok_or_else(|| AppError::internal("The project service is not composed."))
    }

    /// Injects the typed environment service.
    #[must_use]
    pub fn with_environment_service<T>(mut self, service: Arc<T>) -> Self
    where
        T: Send + Sync + 'static,
    {
        self.environment_service = Some(service);
        self
    }

    /// Returns the typed environment service.
    ///
    /// # Errors
    /// Returns an internal error when the exact service type was not composed.
    pub fn environment_service<T>(&self) -> Result<Arc<T>, AppError>
    where
        T: Send + Sync + 'static,
    {
        self.environment_service
            .clone()
            .and_then(|service| service.downcast::<T>().ok())
            .ok_or_else(|| AppError::internal("The environment service is not composed."))
    }

    /// Injects the typed run-configuration service.
    #[must_use]
    pub fn with_run_configuration_service<T>(mut self, service: Arc<T>) -> Self
    where
        T: Send + Sync + 'static,
    {
        self.run_configuration_service = Some(service);
        self
    }

    /// Returns the typed run-configuration service.
    ///
    /// # Errors
    /// Returns an internal error when the exact service type was not composed.
    pub fn run_configuration_service<T>(&self) -> Result<Arc<T>, AppError>
    where
        T: Send + Sync + 'static,
    {
        self.run_configuration_service
            .clone()
            .and_then(|service| service.downcast::<T>().ok())
            .ok_or_else(|| AppError::internal("The run configuration service is not composed."))
    }

    /// Injects the machine-local project-roots resolver.
    #[must_use]
    pub fn with_project_roots<T>(mut self, roots: Arc<T>) -> Self
    where
        T: ProjectRootStore + Send + Sync + 'static,
    {
        self.project_root_store_slot = Some(roots.clone() as Arc<dyn ProjectRootStore>);
        self.project_roots = Some(roots);
        self
    }

    /// Returns the machine-local project-roots resolver.
    ///
    /// # Errors
    /// Returns an internal error when the resolver was not composed.
    pub fn project_roots<T>(&self) -> Result<Arc<T>, AppError>
    where
        T: Send + Sync + 'static,
    {
        self.project_roots
            .clone()
            .and_then(|roots| roots.downcast::<T>().ok())
            .ok_or_else(|| AppError::internal("The project roots resolver is not composed."))
    }

    /// Returns the machine-local project-root store as a trait object for
    /// interface adapters that must not name concrete infrastructure types.
    ///
    /// # Errors
    /// Returns an internal error when no store was composed.
    pub fn project_root_store(&self) -> Result<Arc<dyn ProjectRootStore>, AppError> {
        self.project_root_store_slot
            .clone()
            .ok_or_else(|| AppError::internal("The project roots resolver is not composed."))
    }

    /// Injects the typed usage service.
    #[must_use]
    pub fn with_usage_service<T>(mut self, service: Arc<T>) -> Self
    where
        T: Send + Sync + 'static,
    {
        self.usage_service = Some(service);
        self
    }

    /// Returns the typed usage service.
    ///
    /// # Errors
    /// Returns an internal error when the exact service type was not composed.
    pub fn usage_service<T>(&self) -> Result<Arc<T>, AppError>
    where
        T: Send + Sync + 'static,
    {
        self.usage_service
            .clone()
            .and_then(|service| service.downcast::<T>().ok())
            .ok_or_else(|| AppError::internal("The usage service is not composed."))
    }

    /// Injects the typed managed execution service.
    #[must_use]
    pub fn with_execution_service<T>(mut self, service: Arc<T>) -> Self
    where
        T: Send + Sync + 'static,
    {
        self.execution_service = Some(service);
        self
    }

    /// Returns the typed managed execution service.
    ///
    /// # Errors
    /// Returns an internal error when the exact service type was not composed.
    pub fn execution_service<T>(&self) -> Result<Arc<T>, AppError>
    where
        T: Send + Sync + 'static,
    {
        self.execution_service
            .clone()
            .and_then(|service| service.downcast::<T>().ok())
            .ok_or_else(|| AppError::internal("The execution service is not composed."))
    }

    /// Injects the desktop launcher implementation.
    #[must_use]
    pub fn with_desktop_launcher(mut self, launcher: Arc<dyn DesktopLauncher>) -> Self {
        self.desktop_launcher = Some(launcher);
        self
    }

    /// Returns the composed desktop launcher.
    ///
    /// # Errors
    /// Returns an internal application error when desktop integration was not composed.
    pub fn desktop_launcher(&self) -> Result<Arc<dyn DesktopLauncher>, AppError> {
        self.desktop_launcher
            .clone()
            .ok_or_else(|| AppError::internal("The desktop launcher is not composed."))
    }

    /// Looks up a service. Missing registrations fail closed rather than
    /// silently succeeding.
    ///
    /// # Errors
    /// Returns an internal application error when the requested feature area
    /// was not registered by the composition root.
    pub fn service(&self, area: FeatureArea) -> Result<Arc<dyn FeatureService>, AppError> {
        self.services.get(&area).cloned().ok_or_else(|| {
            AppError::internal(format!("No feature service is registered for {area:?}."))
        })
    }
}

impl fmt::Debug for ServiceRegistry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServiceRegistry")
            .field("areas", &self.services.keys().collect::<Vec<_>>())
            .field("onboarding_composed", &self.onboarding_service.is_some())
            .field("credential_composed", &self.credential_service.is_some())
            .field("profile_composed", &self.profile_service.is_some())
            .field("database_composed", &self.database_service.is_some())
            .field("key_composed", &self.key_service.is_some())
            .field("security_composed", &self.security_service.is_some())
            .field(
                "desktop_launcher_composed",
                &self.desktop_launcher.is_some(),
            )
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{
        CommandInvocation, DeferredFeatureService, FeatureArea, FeatureService, ServiceRegistry,
    };
    use crate::core::context::AppContext;
    use crate::core::errors::ErrorCode;
    use crate::core::types::{ArgumentPresence, CommandPath};

    #[test]
    fn deferred_services_fail_closed_and_typed() {
        let registry = ServiceRegistry::phase_one_deferred();
        let service = registry.service(FeatureArea::Vault).unwrap();
        let context = AppContext::builder().build();
        let invocation = CommandInvocation::new(
            CommandPath::from_segments(["get"]),
            ArgumentPresence::default(),
            false,
        );
        let error = service.execute(&invocation, &context).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Unimplemented);
    }

    #[test]
    fn services_are_injectable() {
        struct Probe;
        impl FeatureService for Probe {
            fn execute(
                &self,
                _invocation: &CommandInvocation,
                _context: &AppContext,
            ) -> Result<super::CommandOutcome, crate::core::errors::AppError> {
                Ok(super::CommandOutcome::silent())
            }
        }

        let registry = ServiceRegistry::phase_one_deferred()
            .with_service(FeatureArea::Utility, Arc::new(Probe));
        assert!(registry.service(FeatureArea::Utility).is_ok());
        assert_eq!(
            DeferredFeatureService::new(FeatureArea::Vault).area(),
            FeatureArea::Vault
        );
    }
}
