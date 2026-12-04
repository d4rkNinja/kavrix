//! Narrow backend boundary consumed by the `init` command adapter.
//!
//! The trait is deliberately aligned with the shared onboarding operations. It
//! exists so terminal interaction, stdin framing, and output mapping can be
//! tested without filesystem or cryptography and so the concurrent
//! `modules::onboarding` integration has exactly one adapter seam. Production
//! behavior must be backed by the real service; the fallback in `service.rs`
//! fails closed and never fabricates initialization.

use crate::commands::init::model::{InitCliOptions, StorageKind};
use crate::core::errors::{AppError, ErrorCode};
use crate::modules::onboarding::service::CancellationToken;
use crate::presentation::terminal::sanitize_control_text;
use crate::security::secrets::SecretString;

/// Installation lookup scope containing no secrets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct InstallationQuery {
    pub(crate) profile_id: Option<String>,
    pub(crate) storage: Option<StorageConfiguration>,
    pub(crate) key_file: Option<String>,
    pub(crate) recovery_file: Option<String>,
    pub(crate) config_dir: Option<String>,
}

/// High-level installation state returned by the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // variants are constructed by the real onboarding service integration
pub(crate) enum InstallationState {
    NotConfigured,
    Configured,
    Incomplete,
}

/// Sanitized installation status and operator guidance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OnboardingStatus {
    pub(crate) state: InstallationState,
    pub(crate) message: String,
    pub(crate) guidance: Vec<String>,
    pub(crate) retry_safe: bool,
}

/// Non-secret platform defaults supplied by the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OnboardingDefaults {
    pub(crate) profile_id: String,
    pub(crate) data_file: String,
    pub(crate) key_file: String,
    pub(crate) recovery_file: String,
    pub(crate) vault_name: String,
    pub(crate) database: String,
    pub(crate) database_collection: String,
    pub(crate) vault_collection: String,
}

/// Secret-free storage validation input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StorageValidationInput {
    pub(crate) kind: StorageKind,
    pub(crate) data_file: Option<String>,
    pub(crate) key_file: String,
    pub(crate) recovery_file: String,
    pub(crate) database: Option<String>,
    pub(crate) database_collection: Option<String>,
    pub(crate) vault_collection: Option<String>,
    pub(crate) allow_insecure_transport: bool,
    pub(crate) config_dir: Option<String>,
}

/// Secret-free first-vault validation input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VaultValidationInput {
    pub(crate) name: String,
}

/// Which passphrase pair is being validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PassphrasePurpose {
    Master,
    Recovery,
}

/// Storage configuration after interface defaults have been applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StorageConfiguration {
    Local {
        data_file: String,
    },
    MongoDb {
        database: String,
        database_collection: String,
        vault_collection: String,
        allow_insecure_transport: bool,
    },
}

/// Non-secret first-vault configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VaultConfiguration {
    pub(crate) name: String,
}

/// Secret material collected through approved input channels.
///
/// There is intentionally no `Clone` or `Debug` implementation.
#[allow(dead_code)] // fields are read by the real service implementation, not the CLI adapter
pub(crate) struct SecretInput {
    pub(crate) master_passphrase: SecretString,
    pub(crate) master_passphrase_confirmation: SecretString,
    pub(crate) recovery_passphrase: SecretString,
    pub(crate) recovery_passphrase_confirmation: SecretString,
    pub(crate) mongo_uri: Option<SecretString>,
}

/// Complete typed initialization request crossing the adapter/service seam.
///
/// There is intentionally no `Clone` or `Debug` implementation because the
/// request contains secret material.
#[allow(dead_code)] // fields are consumed by the real service implementation, not rendered by the adapter
pub(crate) struct InitializationRequest {
    pub(crate) profile_id: String,
    pub(crate) storage: StorageConfiguration,
    pub(crate) key_file: String,
    pub(crate) recovery_file: String,
    pub(crate) vault: VaultConfiguration,
    pub(crate) secrets: SecretInput,
    pub(crate) config_dir: Option<String>,
}

/// Sanitized initialization-plan output. The service owns its content; the
/// adapter renders at most these already-safe lines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct InitializationPreview {
    pub(crate) summary_lines: Vec<String>,
}

/// Real backend progress event. The adapter does not synthesize these events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProgressEvent {
    pub(crate) stage: String,
    pub(crate) stage_index: usize,
    pub(crate) stage_count: usize,
    pub(crate) message: String,
}

/// Verification booleans reported by the service after authenticated readback.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // contract explicitly reports four independent verification booleans
pub(crate) struct InitializationVerification {
    pub(crate) key_file_authenticated: bool,
    pub(crate) datastore_readback_authenticated: bool,
    pub(crate) recovery_kit_authenticated: bool,
    pub(crate) profile_selected: bool,
}

/// Sanitized completed initialization result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InitializationResult {
    pub(crate) profile_id: String,
    pub(crate) database_id: String,
    pub(crate) vault_id: String,
    pub(crate) storage_type: StorageKind,
    pub(crate) storage_location: String,
    pub(crate) key_file: String,
    pub(crate) recovery_file: String,
    pub(crate) recovery_ready: bool,
    pub(crate) verification: InitializationVerification,
}

/// Stable service failure categories named by the onboarding contract, plus
/// `Unavailable` for an honest incomplete composition boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // all contract categories are needed when the real service is wired
pub(crate) enum BackendErrorCategory {
    Validation,
    ExistingInstallation,
    UnsafeDestination,
    Connection,
    UnsupportedStorage,
    Authentication,
    Cancelled,
    Conflict,
    Incomplete,
    Ambiguous,
    Storage,
    Internal,
    Unavailable,
}

/// Sanitized backend failure. The optional field name is stable interface
/// metadata used only for form feedback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BackendError {
    pub(crate) category: BackendErrorCategory,
    pub(crate) field: Option<String>,
    pub(crate) message: String,
}

impl BackendError {
    pub(crate) fn new(category: BackendErrorCategory, message: impl Into<String>) -> Self {
        Self {
            category,
            field: None,
            message: message.into(),
        }
    }

    #[allow(dead_code)] // used by the real service mapping and adapter tests
    pub(crate) fn validation(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            category: BackendErrorCategory::Validation,
            field: Some(field.into()),
            message: message.into(),
        }
    }

    pub(crate) fn with_field(mut self, field: impl Into<String>) -> Self {
        self.field = Some(field.into());
        self
    }

    pub(crate) fn unavailable(message: impl Into<String>) -> Self {
        Self::new(BackendErrorCategory::Unavailable, message)
    }

    pub(crate) const fn is_validation(&self) -> bool {
        matches!(self.category, BackendErrorCategory::Validation)
    }

    /// Returns whether this failure can be corrected by editing preflight input.
    ///
    /// This is exclusively an interactive-navigation hint. It is never a
    /// security decision and is not used to retry initialization after artifact
    /// mutation begins. Conflicts, incomplete/ambiguous state, storage
    /// failures, cancellation, authentication, internal errors, and unavailable
    /// backends remain fatal because retrying input cannot prove those states
    /// safe.
    pub(crate) const fn is_user_correctable_input(&self) -> bool {
        matches!(
            self.category,
            BackendErrorCategory::Validation
                | BackendErrorCategory::ExistingInstallation
                | BackendErrorCategory::UnsafeDestination
                | BackendErrorCategory::Connection
                | BackendErrorCategory::UnsupportedStorage
        )
    }

    /// Maps the typed onboarding failure into the existing stable CLI error
    /// classes. This conversion is intentionally centralized in the adapter.
    pub(crate) fn to_app_error(&self) -> AppError {
        let code = match self.category {
            BackendErrorCategory::Validation => ErrorCode::UsageError,
            BackendErrorCategory::ExistingInstallation
            | BackendErrorCategory::UnsafeDestination
            | BackendErrorCategory::UnsupportedStorage
            | BackendErrorCategory::Conflict => ErrorCode::InvalidConfiguration,
            BackendErrorCategory::Connection
            | BackendErrorCategory::Incomplete
            | BackendErrorCategory::Ambiguous
            | BackendErrorCategory::Storage => ErrorCode::DatastoreFailure,
            BackendErrorCategory::Authentication => ErrorCode::AuthenticationFailed,
            BackendErrorCategory::Cancelled => ErrorCode::ConfirmationRequired,
            BackendErrorCategory::Internal => ErrorCode::UnclassifiedFailure,
            BackendErrorCategory::Unavailable => ErrorCode::Unimplemented,
        };
        let field = self
            .field
            .as_deref()
            .map(|field| format!(" Field: {}.", sanitize_control_text(field)))
            .unwrap_or_default();
        AppError::new(
            code,
            format!(
                "{}{}",
                sanitize_control_text(&self.message).replace('\n', " "),
                field
            ),
        )
    }
}

/// Shared onboarding operations required by the CLI adapter.
pub(crate) trait InitBackend {
    fn status(&self, query: &InstallationQuery) -> Result<OnboardingStatus, BackendError>;

    fn defaults(&self) -> Result<OnboardingDefaults, BackendError>;

    fn validate_storage(
        &self,
        input: &StorageValidationInput,
        mongo_uri: Option<&SecretString>,
    ) -> Result<(), BackendError>;

    fn validate_vault(&self, input: &VaultValidationInput) -> Result<(), BackendError>;

    fn validate_passphrase(
        &self,
        purpose: PassphrasePurpose,
        passphrase: &SecretString,
        confirmation: &SecretString,
    ) -> Result<(), BackendError>;

    /// Validates the recovery-kit destination, confirmation, and independence
    /// from the already collected master passphrase. Secret values are borrowed
    /// only for the backend call and are never copied by the CLI adapter.
    fn validate_recovery(
        &self,
        recovery_file: &str,
        master_passphrase: &SecretString,
        recovery_passphrase: &SecretString,
        recovery_passphrase_confirmation: &SecretString,
    ) -> Result<(), BackendError>;

    /// Returns sanitized advisory strength feedback owned by the shared service.
    fn passphrase_strength(
        &self,
        purpose: PassphrasePurpose,
        passphrase: &SecretString,
    ) -> Result<serde_json::Value, BackendError>;

    fn preview(
        &self,
        request: &InitializationRequest,
    ) -> Result<InitializationPreview, BackendError>;

    fn initialize(
        &self,
        request: InitializationRequest,
        cancellation: &dyn CancellationToken,
        progress: &mut dyn FnMut(ProgressEvent),
    ) -> Result<InitializationResult, BackendError>;
}

/// Applies service-supplied non-secret storage defaults for interface transport.
pub(crate) fn storage_configuration_for(
    options: &InitCliOptions,
    defaults: &OnboardingDefaults,
) -> StorageConfiguration {
    match options.storage_or_default() {
        StorageKind::Local => StorageConfiguration::Local {
            data_file: options
                .data_file
                .clone()
                .unwrap_or_else(|| defaults.data_file.clone()),
        },
        StorageKind::MongoDb => StorageConfiguration::MongoDb {
            database: options
                .database
                .clone()
                .unwrap_or_else(|| defaults.database.clone()),
            database_collection: options
                .database_collection
                .clone()
                .unwrap_or_else(|| defaults.database_collection.clone()),
            vault_collection: options
                .vault_collection
                .clone()
                .unwrap_or_else(|| defaults.vault_collection.clone()),
            allow_insecure_transport: options.flags.allow_insecure_transport,
        },
    }
}

/// Builds the typed request by applying service-supplied defaults to explicit
/// interface values. No canonicalization, filesystem inspection, or domain
/// validation occurs here.
pub(crate) fn build_initialization_request(
    options: &InitCliOptions,
    defaults: &OnboardingDefaults,
    secrets: SecretInput,
) -> InitializationRequest {
    let storage = storage_configuration_for(options, defaults);

    InitializationRequest {
        profile_id: options
            .profile_id
            .clone()
            .unwrap_or_else(|| defaults.profile_id.clone()),
        storage,
        key_file: options
            .key_file
            .clone()
            .unwrap_or_else(|| defaults.key_file.clone()),
        recovery_file: options
            .recovery_file
            .clone()
            .unwrap_or_else(|| defaults.recovery_file.clone()),
        vault: VaultConfiguration {
            name: options
                .vault_name
                .clone()
                .unwrap_or_else(|| defaults.vault_name.clone()),
        },
        secrets,
        config_dir: options.config_dir.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BackendError, OnboardingDefaults, SecretInput, StorageConfiguration, VaultConfiguration,
        build_initialization_request,
    };
    use crate::commands::init::model::{InitCliOptions, StorageKind};
    use crate::core::errors::ErrorCode;
    use crate::security::secrets::SecretString;

    fn defaults() -> OnboardingDefaults {
        OnboardingDefaults {
            profile_id: "default".to_owned(),
            data_file: "default.vault".to_owned(),
            key_file: "default.key".to_owned(),
            recovery_file: "default.recovery".to_owned(),
            vault_name: "Personal".to_owned(),
            database: "kavrix".to_owned(),
            database_collection: "kavrix_databases".to_owned(),
            vault_collection: "kavrix_vaults".to_owned(),
        }
    }

    fn secrets() -> SecretInput {
        SecretInput {
            master_passphrase: SecretString::new("synthetic master"),
            master_passphrase_confirmation: SecretString::new("synthetic master"),
            recovery_passphrase: SecretString::new("synthetic recovery"),
            recovery_passphrase_confirmation: SecretString::new("synthetic recovery"),
            mongo_uri: None,
        }
    }

    #[test]
    fn request_uses_service_defaults_when_flags_are_absent() {
        let request =
            build_initialization_request(&InitCliOptions::default(), &defaults(), secrets());
        assert_eq!(request.profile_id, "default");
        assert_eq!(request.key_file, "default.key");
        assert_eq!(request.vault.name, "Personal");
        assert!(matches!(
            request.storage,
            StorageConfiguration::Local { ref data_file } if data_file == "default.vault"
        ));
    }

    #[test]
    fn explicit_mongo_values_are_mapped_without_uri_in_configuration() {
        let mut options = InitCliOptions {
            storage: Some(StorageKind::MongoDb),
            database: Some("db".to_owned()),
            database_collection: Some("dbs".to_owned()),
            vault_collection: Some("vaults".to_owned()),
            ..InitCliOptions::default()
        };
        options.flags.allow_insecure_transport = true;
        let request = build_initialization_request(&options, &defaults(), secrets());
        assert!(matches!(
            request.storage,
            StorageConfiguration::MongoDb {
                ref database,
                ref database_collection,
                ref vault_collection,
                allow_insecure_transport: true
            } if database == "db" && database_collection == "dbs" && vault_collection == "vaults"
        ));
    }

    #[test]
    fn backend_error_mapping_is_stable_and_control_safe() {
        let error = BackendError::validation("vault.name", "invalid\n\u{1b}name");
        let app = error.to_app_error();
        assert_eq!(app.code(), ErrorCode::UsageError);
        assert!(!app.message().contains('\n'));
        assert!(!app.message().contains('\u{1b}'));
    }

    #[test]
    fn unavailable_is_honest_unimplemented_failure() {
        let error = BackendError::unavailable("backend unavailable").to_app_error();
        assert_eq!(error.code(), ErrorCode::Unimplemented);
    }

    #[test]
    fn correctable_input_classification_does_not_include_conflict_or_incomplete_state() {
        assert!(BackendError::validation("field", "correctable").is_user_correctable_input());
        assert!(
            BackendError::new(
                super::BackendErrorCategory::UnsafeDestination,
                "correctable"
            )
            .is_user_correctable_input()
        );
        assert!(
            !BackendError::new(super::BackendErrorCategory::Conflict, "race")
                .is_user_correctable_input()
        );
        assert!(
            !BackendError::new(super::BackendErrorCategory::Incomplete, "uncertain")
                .is_user_correctable_input()
        );
    }

    #[test]
    fn vault_configuration_is_non_secret_and_debuggable() {
        let vault = VaultConfiguration {
            name: "Personal".to_owned(),
        };
        assert!(format!("{vault:?}").contains("Personal"));
    }
}
