//! Production onboarding-service integration seam.
//!
//! This adapter maps CLI transport types onto the shared onboarding service.
//! It contains no cryptographic, persistence, filesystem, or validation logic.

use std::sync::Arc;

use crate::commands::init::backend::{
    BackendError, BackendErrorCategory, InitBackend, InitializationPreview, InitializationRequest,
    InitializationResult, InitializationVerification, InstallationQuery, InstallationState,
    OnboardingDefaults, OnboardingStatus, PassphrasePurpose, ProgressEvent, StorageConfiguration,
    StorageValidationInput, VaultValidationInput,
};
use crate::commands::init::model::StorageKind;
use crate::core::context::AppContext;
use crate::modules::onboarding::application::OnboardingService;
use crate::modules::onboarding::service::OnboardingEngine;
use crate::modules::onboarding::service::{
    CancellationToken, FailureCategory, IncompleteInspectionRequest,
    InitializationRequest as EngineRequest, ProgressEvent as EngineProgress, StorageSelection,
    storage_summary,
};
use crate::security::secrets::SecretString;

/// Returns the production backend composed in `bootstrap`.
pub(crate) fn production_backend(context: &AppContext) -> SharedInitBackend {
    SharedInitBackend {
        service: context
            .services()
            .onboarding_service::<OnboardingService>()
            .ok(),
    }
}

/// CLI adapter over the shared onboarding service.
pub(crate) struct SharedInitBackend {
    service: Option<Arc<OnboardingService>>,
}

impl SharedInitBackend {
    fn service(&self) -> Result<&OnboardingService, BackendError> {
        self.service.as_deref().ok_or_else(|| {
            BackendError::unavailable(
                "The shared Rust onboarding service is not composed. Initialization was not attempted.",
            )
        })
    }
}

/// Maps the stable field named by the current shared-engine message when the
/// engine itself does not carry typed field metadata.
///
/// This is interface-navigation metadata only. The engine remains the validation
/// authority; a missing or ambiguous match intentionally yields no field rather
/// than guessing. The patterns are ordered from most-specific cross-field
/// messages to broader single-field names.
fn infer_error_field(message: &str) -> Option<&'static str> {
    let text = message.to_ascii_lowercase();
    if text.contains("master and recovery passphrases") {
        Some("recoveryPassphrase")
    } else if text.contains("master passphrase confirmation") {
        Some("masterPassphraseConfirmation")
    } else if text.contains("recovery passphrase confirmation") {
        Some("recoveryPassphraseConfirmation")
    } else if text.contains("master passphrase") {
        Some("masterPassphrase")
    } else if text.contains("recovery passphrase") {
        Some("recoveryPassphrase")
    } else if text.contains("mongodb connection string")
        || text.contains("connection uri")
        || text.contains("insecure remote transport")
    {
        Some("mongoUri")
    } else if text.contains("recovery anchor") {
        Some("recoveryFile")
    } else if text.contains("key anchor") || text.contains("anchor file") {
        Some("keyFile")
    } else if text.contains("data lock")
        || text.contains("data file")
        || text.contains("storage directory")
    {
        Some("dataFile")
    } else if text.contains("recovery file") {
        Some("recoveryFile")
    } else if text.contains("key file") {
        Some("keyFile")
    } else if text.contains("database and vault collections") {
        Some("vaultCollection")
    } else if text.contains("database collection") {
        Some("databaseCollection")
    } else if text.contains("vault collection") {
        Some("vaultCollection")
    } else if text.contains("database name") {
        Some("database")
    } else if text.contains("vault name") {
        Some("vaultName")
    } else if text.contains("profile id") {
        Some("profileId")
    } else if text.contains("configuration directory")
        || text.contains("registry path")
        || text.contains("profile registry")
        || text.contains("initialization lock")
    {
        Some("configDir")
    } else {
        None
    }
}

fn map_error_with_fallback(
    error: crate::modules::onboarding::service::OnboardingError,
    fallback_field: Option<&'static str>,
) -> BackendError {
    let category = match error.category {
        FailureCategory::Validation => BackendErrorCategory::Validation,
        FailureCategory::ExistingInstallation => BackendErrorCategory::ExistingInstallation,
        FailureCategory::UnsafeDestination => BackendErrorCategory::UnsafeDestination,
        FailureCategory::Connection => BackendErrorCategory::Connection,
        FailureCategory::UnsupportedStorage => BackendErrorCategory::UnsupportedStorage,
        FailureCategory::Authentication => BackendErrorCategory::Authentication,
        FailureCategory::Cancelled => BackendErrorCategory::Cancelled,
        FailureCategory::Conflict => BackendErrorCategory::Conflict,
        FailureCategory::Incomplete => BackendErrorCategory::Incomplete,
        FailureCategory::Ambiguous => BackendErrorCategory::Ambiguous,
        FailureCategory::Storage => BackendErrorCategory::Storage,
        FailureCategory::Internal => BackendErrorCategory::Internal,
    };
    let field = infer_error_field(&error.message).or(fallback_field);
    BackendError {
        category,
        field: field.map(str::to_owned),
        message: error.message,
    }
}

fn map_error(error: crate::modules::onboarding::service::OnboardingError) -> BackendError {
    map_error_with_fallback(error, None)
}

fn storage_selection_for(storage: &StorageConfiguration) -> StorageSelection {
    match storage {
        StorageConfiguration::Local { data_file } => StorageSelection::File {
            data_file: data_file.clone(),
        },
        StorageConfiguration::MongoDb {
            database,
            database_collection,
            vault_collection,
            allow_insecure_transport,
        } => StorageSelection::MongoDb {
            database: database.clone(),
            database_collection: database_collection.clone(),
            vault_collection: vault_collection.clone(),
            allow_insecure_transport: *allow_insecure_transport,
        },
    }
}

fn engine_request(request: InitializationRequest) -> EngineRequest {
    let storage = match request.storage {
        StorageConfiguration::Local { data_file } => StorageSelection::File { data_file },
        StorageConfiguration::MongoDb {
            database,
            database_collection,
            vault_collection,
            allow_insecure_transport,
        } => StorageSelection::MongoDb {
            database,
            database_collection,
            vault_collection,
            allow_insecure_transport,
        },
    };
    EngineRequest {
        profile_id: Some(request.profile_id),
        storage,
        key_file: request.key_file,
        recovery_file: request.recovery_file,
        vault_name: request.vault.name,
        master_passphrase: request.secrets.master_passphrase,
        master_passphrase_confirmation: request.secrets.master_passphrase_confirmation,
        recovery_passphrase: request.secrets.recovery_passphrase,
        recovery_passphrase_confirmation: request.secrets.recovery_passphrase_confirmation,
        mongo_uri: request.secrets.mongo_uri,
        config_dir: request.config_dir,
    }
}

fn engine_request_validation_copy(request: &InitializationRequest) -> EngineRequest {
    let storage = match &request.storage {
        StorageConfiguration::Local { data_file } => StorageSelection::File {
            data_file: data_file.clone(),
        },
        StorageConfiguration::MongoDb {
            database,
            database_collection,
            vault_collection,
            allow_insecure_transport,
        } => StorageSelection::MongoDb {
            database: database.clone(),
            database_collection: database_collection.clone(),
            vault_collection: vault_collection.clone(),
            allow_insecure_transport: *allow_insecure_transport,
        },
    };
    EngineRequest {
        profile_id: Some(request.profile_id.clone()),
        storage,
        key_file: request.key_file.clone(),
        recovery_file: request.recovery_file.clone(),
        vault_name: request.vault.name.clone(),
        master_passphrase: request.secrets.master_passphrase.clone_secret(),
        master_passphrase_confirmation: request
            .secrets
            .master_passphrase_confirmation
            .clone_secret(),
        recovery_passphrase: request.secrets.recovery_passphrase.clone_secret(),
        recovery_passphrase_confirmation: request
            .secrets
            .recovery_passphrase_confirmation
            .clone_secret(),
        mongo_uri: request
            .secrets
            .mongo_uri
            .as_ref()
            .map(SecretString::clone_secret),
        config_dir: request.config_dir.clone(),
    }
}

fn storage_selection(input: &StorageValidationInput) -> StorageSelection {
    match input.kind {
        StorageKind::Local => StorageSelection::File {
            data_file: input.data_file.clone().unwrap_or_default(),
        },
        StorageKind::MongoDb => StorageSelection::MongoDb {
            database: input.database.clone().unwrap_or_default(),
            database_collection: input.database_collection.clone().unwrap_or_default(),
            vault_collection: input.vault_collection.clone().unwrap_or_default(),
            allow_insecure_transport: input.allow_insecure_transport,
        },
    }
}

impl InitBackend for SharedInitBackend {
    #[allow(clippy::too_many_lines)]
    fn status(&self, query: &InstallationQuery) -> Result<OnboardingStatus, BackendError> {
        let service = self.service()?;
        let value = service
            .engine()
            .onboarding_status(query.config_dir.as_deref());
        let current = value
            .get("currentProfile")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);

        let registry_installed = value
            .get("installed")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let configured_status = || OnboardingStatus {
            state: InstallationState::Configured,
            message: format!(
                "Kavrix is already configured{}.",
                current
                    .clone()
                    .map(|id| format!(" with profile '{id}'"))
                    .unwrap_or_default()
            ),
            guidance: vec![
                "Open Kavrix or inspect the existing profile instead of initializing again."
                    .to_owned(),
            ],
            retry_safe: false,
        };

        let (Some(storage), Some(key_file), Some(recovery_file)) = (
            query.storage.clone(),
            query.key_file.clone(),
            query.recovery_file.clone(),
        ) else {
            return if registry_installed {
                Ok(configured_status())
            } else {
                Ok(OnboardingStatus {
                    state: InstallationState::NotConfigured,
                    message: "No existing Kavrix installation was detected.".to_owned(),
                    guidance: vec![],
                    retry_safe: true,
                })
            };
        };
        let engine_storage = match storage {
            StorageConfiguration::Local { data_file } => StorageSelection::File { data_file },
            StorageConfiguration::MongoDb {
                database,
                database_collection,
                vault_collection,
                allow_insecure_transport,
            } => StorageSelection::MongoDb {
                database,
                database_collection,
                vault_collection,
                allow_insecure_transport,
            },
        };
        let inspection = service
            .engine()
            .onboarding_inspect_incomplete(&IncompleteInspectionRequest {
                profile_id: query.profile_id.clone(),
                storage: Some(engine_storage),
                key_file: Some(key_file),
                recovery_file: Some(recovery_file),
                config_dir: query.config_dir.clone(),
                // The status gate runs before secret collection. For MongoDB
                // this intentionally yields unknown server-side state rather
                // than inventing an unauthenticated inspection path.
                mongo_uri: None,
            })
            .map_err(map_error)?;
        match inspection.assessment {
            "clean" if registry_installed => Ok(configured_status()),
            "clean" => Ok(OnboardingStatus {
                state: InstallationState::NotConfigured,
                message: "No existing Kavrix installation was detected.".to_owned(),
                guidance: vec![],
                retry_safe: true,
            }),
            "complete-no-incomplete-evidence" => Ok(configured_status()),
            "ambiguous-mongodb-server-unverified" if !registry_installed => Ok(OnboardingStatus {
                state: InstallationState::NotConfigured,
                message: "No local Kavrix installation was detected; MongoDB occupancy will be checked after the connection URI is supplied.".to_owned(),
                guidance: vec![],
                retry_safe: true,
            }),
            "partial-artifacts-coherent-retained" => Ok(OnboardingStatus {
                state: InstallationState::Incomplete,
                message: "Structurally consistent initialization artifacts exist, but no profile was registered.".to_owned(),
                guidance: vec![
                    "Retrying the same destinations will fail closed because they are occupied. Inspect, move, or remove those artifacts only after independent verification, or choose new protected destinations.".to_owned(),
                ],
                retry_safe: false,
            }),
            "stale-lock-manual-inspection" => Ok(OnboardingStatus {
                state: InstallationState::Incomplete,
                message: "Only initialization or storage lock remnants were detected; no key, recovery, datastore, anchor, or profile artifact exists.".to_owned(),
                guidance: vec![
                    "The initialization attempt itself will fail closed if a live process still holds the lock; otherwise the dead-owner lock is reconciled before retry.".to_owned(),
                ],
                retry_safe: true,
            }),
            "partial-artifacts-retained-unverified" => Ok(OnboardingStatus {
                state: InstallationState::Incomplete,
                message: "Initialization remnants exist but could not be verified.".to_owned(),
                guidance: vec![
                    "Verify that no initialization is running and inspect the protected artifacts manually before retrying; nothing is deleted automatically.".to_owned(),
                ],
                retry_safe: false,
            }),
            _ => Ok(OnboardingStatus {
                state: InstallationState::Incomplete,
                message: "The registered profile and expected initialization artifacts are incomplete or inconsistent.".to_owned(),
                guidance: vec![
                    "Inspect the protected artifacts manually before retrying; do not delete key, recovery, datastore, or anchor files unless you have independently verified they are redundant.".to_owned(),
                ],
                retry_safe: false,
            }),
        }
    }

    fn defaults(&self) -> Result<OnboardingDefaults, BackendError> {
        let service = self.service()?;
        let value = service.engine().onboarding_defaults();
        let get = |key: &str, fallback: &str| {
            value
                .get(key)
                .and_then(serde_json::Value::as_str)
                .unwrap_or(fallback)
                .to_owned()
        };
        Ok(OnboardingDefaults {
            profile_id: get("profileId", "default"),
            data_file: get("dataFile", "./kavrix.vault"),
            key_file: get("keyFile", "./kavrix.key"),
            recovery_file: get("recoveryFile", "./kavrix.recovery"),
            vault_name: get("vaultName", "Personal"),
            database: get("database", "kavrix"),
            database_collection: get("databaseCollection", "kavrix_databases"),
            vault_collection: get("vaultCollection", "kavrix_vaults"),
        })
    }

    fn validate_storage(
        &self,
        input: &StorageValidationInput,
        mongo_uri: Option<&SecretString>,
    ) -> Result<(), BackendError> {
        let service = self.service()?;
        let selection = storage_selection(input);
        let storage_field =
            matches!(selection, StorageSelection::File { .. }).then_some("dataFile");
        service
            .engine()
            .onboarding_validate_storage(&selection, mongo_uri)
            .map_err(|error| map_error_with_fallback(error, storage_field))?;
        if let (StorageSelection::MongoDb { .. }, Some(uri)) = (&selection, mongo_uri) {
            let outcome = service
                .engine()
                .onboarding_test_connection(uri, input.allow_insecure_transport);
            if outcome.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                return Err(BackendError::new(
                    BackendErrorCategory::Connection,
                    outcome
                        .get("detail")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("MongoDB connection failed"),
                )
                .with_field("mongoUri"));
            }
            if outcome
                .get("transactionCapable")
                .and_then(serde_json::Value::as_bool)
                != Some(true)
            {
                return Err(BackendError::new(
                    BackendErrorCategory::UnsupportedStorage,
                    outcome
                        .get("detail")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("MongoDB deployment does not support required transactions"),
                )
                .with_field("mongoUri"));
            }
        }
        Ok(())
    }

    fn validate_vault(&self, input: &VaultValidationInput) -> Result<(), BackendError> {
        self.service()?
            .engine()
            .onboarding_validate_vault(&input.name)
            .map_err(|error| map_error_with_fallback(error, Some("vaultName")))
    }

    fn validate_passphrase(
        &self,
        purpose: PassphrasePurpose,
        passphrase: &SecretString,
        confirmation: &SecretString,
    ) -> Result<(), BackendError> {
        let fallback = match purpose {
            PassphrasePurpose::Master => "masterPassphrase",
            PassphrasePurpose::Recovery => "recoveryPassphrase",
        };
        self.service()?
            .engine()
            .onboarding_validate_passphrase_pair(
                passphrase,
                confirmation,
                matches!(purpose, PassphrasePurpose::Recovery),
            )
            .map_err(|error| map_error_with_fallback(error, Some(fallback)))
    }

    fn validate_recovery(
        &self,
        recovery_file: &str,
        master_passphrase: &SecretString,
        recovery_passphrase: &SecretString,
        recovery_passphrase_confirmation: &SecretString,
    ) -> Result<(), BackendError> {
        let service = self.service()?;
        service
            .engine()
            .onboarding_validate_recovery_configuration(
                recovery_file,
                recovery_passphrase,
                recovery_passphrase_confirmation,
            )
            .map_err(|error| map_error_with_fallback(error, Some("recoveryFile")))?;
        service
            .engine()
            .onboarding_validate_recovery(recovery_passphrase, master_passphrase)
            .map_err(|error| map_error_with_fallback(error, Some("recoveryPassphrase")))
    }

    fn passphrase_strength(
        &self,
        _purpose: PassphrasePurpose,
        passphrase: &SecretString,
    ) -> Result<serde_json::Value, BackendError> {
        self.service()?;
        Ok(OnboardingEngine::passphrase_strength(passphrase))
    }

    fn preview(
        &self,
        request: &InitializationRequest,
    ) -> Result<InitializationPreview, BackendError> {
        // The shared engine remains the validation authority. Secret fields
        // are explicitly cloned into short-lived zeroizing request storage
        // because this adapter must retain the original request for the
        // subsequent initialization call.
        let validation_request = engine_request_validation_copy(request);
        let preview = self
            .service()?
            .engine()
            .onboarding_preview(&validation_request)
            .map_err(map_error)?;
        Ok(InitializationPreview {
            summary_lines: vec![
                format!("Storage: {}", preview.storage_type),
                format!("Storage location: {}", preview.storage_location),
                format!("Vault name: {}", preview.vault_name),
                format!("Owner key file: {}", preview.key_file),
                format!("Recovery kit file: {}", preview.recovery_file),
                "Recovery kit: independently protected and verified".to_owned(),
            ],
        })
    }

    fn initialize(
        &self,
        request: InitializationRequest,
        cancellation: &dyn CancellationToken,
        progress: &mut dyn FnMut(ProgressEvent),
    ) -> Result<InitializationResult, BackendError> {
        let service = self.service()?;
        let storage_type = match &request.storage {
            StorageConfiguration::Local { .. } => StorageKind::Local,
            StorageConfiguration::MongoDb { .. } => StorageKind::MongoDb,
        };
        let storage_location = storage_summary(&storage_selection_for(&request.storage)).1;
        let key_file = request.key_file.clone();
        let recovery_file = request.recovery_file.clone();
        let engine_request = engine_request(request);
        let mut sink = |event: EngineProgress| {
            progress(ProgressEvent {
                stage: event.stage.to_owned(),
                stage_index: event.sequence as usize,
                stage_count: event.total as usize,
                message: event.stage.replace('-', " "),
            });
        };
        let receipt = service
            .engine()
            .onboarding_initialize(&engine_request, cancellation, Some(&mut sink))
            .map_err(map_error)?;
        Ok(InitializationResult {
            profile_id: receipt.profile_id,
            database_id: receipt.database_id,
            vault_id: receipt.vault_id,
            storage_type,
            storage_location,
            key_file,
            recovery_file,
            recovery_ready: receipt.recovery_ready,
            verification: InitializationVerification {
                key_file_authenticated: true,
                datastore_readback_authenticated: true,
                recovery_kit_authenticated: true,
                profile_selected: true,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{infer_error_field, map_error_with_fallback};
    use crate::commands::init::backend::BackendErrorCategory;
    use crate::modules::onboarding::service::{FailureCategory, OnboardingError};

    fn error(message: &str) -> OnboardingError {
        OnboardingError {
            category: FailureCategory::Validation,
            message: message.to_owned(),
        }
    }

    #[test]
    fn engine_messages_map_to_navigation_fields_without_changing_engine_errors() {
        assert_eq!(
            infer_error_field("master and recovery passphrases must differ"),
            Some("recoveryPassphrase")
        );
        assert_eq!(
            infer_error_field("recovery passphrase confirmation does not match"),
            Some("recoveryPassphraseConfirmation")
        );
        assert_eq!(
            infer_error_field("database collection may contain only [A-Za-z0-9_-]"),
            Some("databaseCollection")
        );
        assert_eq!(
            infer_error_field("vault collection may contain only [A-Za-z0-9_-]"),
            Some("vaultCollection")
        );
        assert_eq!(
            infer_error_field("recovery file: parent directory does not exist"),
            Some("recoveryFile")
        );
        assert_eq!(infer_error_field("storage connection failed"), None);
    }

    #[test]
    fn operation_fallback_is_used_only_when_message_has_no_field() {
        let mapped =
            map_error_with_fallback(error("parent directory does not exist"), Some("dataFile"));
        assert_eq!(mapped.category, BackendErrorCategory::Validation);
        assert_eq!(mapped.field.as_deref(), Some("dataFile"));

        let explicit = map_error_with_fallback(error("key file path is invalid"), Some("dataFile"));
        assert_eq!(explicit.field.as_deref(), Some("keyFile"));
    }
}
