//! Explicit application composition root.

use std::io::IsTerminal;
use std::sync::Arc;

use crate::core::context::AppContext;
use crate::core::contracts::{FeatureArea, ServiceRegistry};
use crate::core::types::RuntimeEnvironment;
use crate::core::types::time::SystemClock;
use crate::infrastructure::clipboard::LocalClipboard;
use crate::infrastructure::crypto::RustCryptoPrimitives;
use crate::infrastructure::filesystem::LocalProtectedFileSystem;
use crate::infrastructure::ipc::tauri::TauriDesktopLauncher;
use crate::infrastructure::locking::LocalLocking;
use crate::infrastructure::process::LocalProcessRunner;
use crate::infrastructure::project_roots::FsProjectRootResolver;
use crate::infrastructure::storage::LocalDatabaseStoreFactory;
use crate::modules::activity::UsageService;
use crate::modules::credential::folders::FolderService;
use crate::modules::credential::tags::TagService;
use crate::modules::environment::EnvironmentService;
use crate::modules::migration::MigrationService;
use crate::modules::note::NoteService;
use crate::modules::onboarding::application::OnboardingService;
use crate::modules::project::{ProjectService, RunConfigurationService};
use crate::modules::{
    agent::AgentService, audit::AuditService, backup::BackupService, credential::CredentialService,
    database::DatabaseService, execution::ExecutionService, grant::GrantService, key::KeyService,
    policy::PolicyService, profile::ProfileService, recovery::RecoveryService,
    security::SecurityService, session::SessionService, transfer::TransferService,
    utility::UtilityService, vault::VaultService,
};
use crate::presentation::terminal::ColorPolicy;

macro_rules! composed_service {
    ($registry:expr, $area:expr, $service:ty) => {
        $registry.with_service($area, Arc::new(<$service>::new()))
    };
}

/// Captures the immutable terminal/process environment snapshot for one
/// invocation.
///
/// Detection happens exactly once at the composition root so interfaces share
/// one consistent view. Color is permitted only on a terminal stdout and is
/// disabled by the presence of `NO_COLOR` (matching the legacy normalization,
/// which treated any defined value as disabling) or by `TERM=dumb`.
/// Non-interactive invocations always yield the conservative no-color result.
fn detect_environment() -> RuntimeEnvironment {
    let stdin_is_terminal = std::io::stdin().is_terminal();
    let stdout_is_terminal = std::io::stdout().is_terminal();
    let stderr_is_terminal = std::io::stderr().is_terminal();
    let no_color = std::env::var_os("NO_COLOR").is_some();
    let term_dumb = std::env::var("TERM").is_ok_and(|term| term == "dumb");
    let color_permitted =
        ColorPolicy::detect(stdout_is_terminal, no_color, term_dumb) == ColorPolicy::Enabled;
    RuntimeEnvironment::new(
        stdin_is_terminal,
        stdout_is_terminal,
        stderr_is_terminal,
        color_permitted,
    )
}

/// Builds the invocation-scoped application context.
///
/// Expensive services are intentionally not initialized eagerly. Phase 1
/// composition wires feature-owned fail-closed boundaries instead of
/// pretending that unmigrated security workflows are operational. No storage,
/// keychain, socket, file, process, or prompt is opened here.
#[must_use]
#[allow(clippy::too_many_lines)] // Explicit composition-root wiring is intentionally linear and auditable.
pub fn bootstrap() -> AppContext {
    let registry = ServiceRegistry::phase_one_deferred();
    let registry = composed_service!(registry, FeatureArea::Policy, PolicyService);
    let registry = composed_service!(registry, FeatureArea::Grant, GrantService);
    let registry = composed_service!(registry, FeatureArea::Session, SessionService);
    let registry = composed_service!(registry, FeatureArea::Agent, AgentService);
    let registry = composed_service!(registry, FeatureArea::Audit, AuditService);
    let registry = composed_service!(registry, FeatureArea::Backup, BackupService);
    let registry = composed_service!(registry, FeatureArea::Recovery, RecoveryService);
    let registry = composed_service!(registry, FeatureArea::Transfer, TransferService);
    let registry = composed_service!(registry, FeatureArea::Utility, UtilityService);

    let clock = Arc::new(SystemClock);
    let crypto = Arc::new(RustCryptoPrimitives::new());
    let filesystem = Arc::new(LocalProtectedFileSystem::new());
    let locking = Arc::new(LocalLocking::new());
    let stores = Arc::new(LocalDatabaseStoreFactory::new());
    let mut credential_service = CredentialService::new(
        crypto.clone(),
        filesystem.clone(),
        stores.clone(),
        clock.clone(),
        locking.clone(),
    );
    credential_service.set_clipboard_port(Arc::new(LocalClipboard::new()));
    let credential = Arc::new(credential_service);
    let folders = Arc::new(FolderService::new(credential.clone()));
    let tags = Arc::new(TagService::new(credential.clone()));
    let notes = Arc::new(NoteService::new(credential.clone()));
    let migration = Arc::new(MigrationService::new(credential.clone()));
    let vault_service = Arc::new(VaultService::new(credential.clone()));
    let registry = registry
        .with_service(FeatureArea::Vault, vault_service.clone())
        .with_vault_service(vault_service.clone())
        .with_service(FeatureArea::Credential, credential.clone())
        .with_credential_service(credential.clone())
        .with_folder_service(folders.clone())
        .with_tag_service(tags.clone())
        .with_note_service(notes.clone())
        .with_migration_service(migration);
    let projects = Arc::new(ProjectService::new(credential.clone()));
    let environments = Arc::new(EnvironmentService::new(projects.clone()));
    let run_configurations = Arc::new(RunConfigurationService::new(credential.clone()));
    let usage = Arc::new(UsageService::new(credential.clone()));
    let process = Arc::new(LocalProcessRunner::new());
    let roots = Arc::new(FsProjectRootResolver::new(filesystem.clone(), None));
    let execution = Arc::new(ExecutionService::new(
        projects.clone(),
        environments.clone(),
        run_configurations.clone(),
        usage.clone(),
        process,
        roots.clone(),
    ));
    let registry = registry
        .with_service(FeatureArea::Execution, execution.clone())
        .with_project_service(projects.clone())
        .with_environment_service(environments.clone())
        .with_run_configuration_service(run_configurations.clone())
        .with_project_roots(roots.clone())
        .with_usage_service(usage.clone())
        .with_execution_service(execution.clone());
    let onboarding = Arc::new(OnboardingService::new(
        crypto.clone(),
        filesystem.clone(),
        locking.clone(),
        stores.clone(),
        clock.clone(),
    ));
    let profile = Arc::new(ProfileService::new(
        crypto.clone(),
        filesystem.clone(),
        locking.clone(),
        stores.clone(),
        onboarding.clone(),
        clock.clone(),
    ));
    let database = Arc::new(DatabaseService::new(filesystem.clone(), stores.clone()));
    let key = Arc::new(KeyService::new(
        crypto.clone(),
        filesystem.clone(),
        stores.clone(),
        clock.clone(),
        locking.clone(),
    ));
    let security = Arc::new(SecurityService::new(key.clone()));
    let registry = registry
        .with_service(FeatureArea::Key, key.clone())
        .with_key_service(key.clone())
        .with_service(FeatureArea::Security, security.clone())
        .with_security_service(security.clone())
        .with_service(FeatureArea::Profile, profile.clone())
        .with_service(FeatureArea::Database, database.clone())
        .with_profile_service(profile.clone())
        .with_database_service(database.clone())
        .with_onboarding_service(onboarding.clone())
        .with_desktop_launcher(Arc::new(TauriDesktopLauncher::new(
            onboarding,
            credential.clone(),
            profile.clone(),
            database.clone(),
            vault_service.clone(),
            key.clone(),
            security.clone(),
            projects.clone(),
            environments.clone(),
            run_configurations.clone(),
            roots.clone(),
            usage.clone(),
            execution.clone(),
            folders,
            tags,
            notes,
        )));

    AppContext::builder()
        .with_clock(clock)
        .with_services(registry)
        .with_project_config(Arc::new(crate::config::project::FileProjectConfig))
        .with_environment(detect_environment())
        .build()
}
