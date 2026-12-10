//! Onboarding engine: real end-to-end initialization with legacy-compatible
//! artifacts, stage-boundary cancellation, sanitized progress, and typed
//! validation. Interface-agnostic — CLI, TUI, and desktop adapters consume
//! this service without duplicating business rules.

// The engine intentionally exposes instance methods even when individual
// validation operations are stateless: dependency lifetime and interface
// consistency are part of the application-service contract.
#![allow(clippy::unused_self)]

use std::path::PathBuf;

use serde_json::json;

use crate::modules::database::documents::{
    CONTAINER_MAX_BYTES, REVISION_ANCHOR_MAX_BYTES, container_from_bytes, revision_anchor_parse,
};
use crate::modules::database::factory::{
    build_initialization, verify_readback, verify_revision_anchor,
};
use crate::modules::database::keyfile::{
    KEYFILE_MAX_BYTES, open_key_file, parse_key_file, serialize_key_file,
};
use crate::modules::database::store::{
    DatabaseStoreFactoryPort, DatabaseStorePort, StoreError, StoreInspection,
};
use crate::modules::profile::registry::{
    ProfileEntry, ProfileRegistry, ProfileStorage, registry_from_bytes, registry_to_bytes,
};
use crate::modules::recovery::kit::{
    RECOVERY_KIT_MAX_BYTES, open_recovery_kit, parse_recovery_kit_metadata, serialize_recovery_kit,
};
use crate::security::crypto::CryptoPrimitives;
use crate::security::protection::{
    LockPort, PathOccupant, ProtectedFileSystemPort, ProtectionErrorKind,
};
use crate::security::secrets::SecretString;
use crate::shared::paths::ProtectedPathBuf;

pub const PROGRESS_STAGES: [&str; 10] = [
    "validating-configuration",
    "preparing-protected-storage",
    "generating-encryption-keys",
    "creating-owner-key",
    "creating-encrypted-database",
    "creating-vault",
    "preparing-recovery-kit",
    "verifying-initialization",
    "publishing-configuration",
    "completing-setup",
];

/// Shared non-secret storage display summary used by interface adapters. The
/// MongoDB form intentionally excludes the connection URI and credentials;
/// database and collection names are the minimum non-secret location metadata
/// needed for reconciliation.
pub fn storage_summary(selection: &StorageSelection) -> (&'static str, String) {
    match selection {
        StorageSelection::File { data_file } => ("local", data_file.clone()),
        StorageSelection::MongoDb {
            database,
            database_collection,
            ..
        } => ("mongodb", format!("{database}/{database_collection}")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureCategory {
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
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct OnboardingError {
    pub category: FailureCategory,
    pub message: String,
}

fn onb_error(category: FailureCategory, message: impl Into<String>) -> OnboardingError {
    OnboardingError {
        category,
        message: message.into(),
    }
}

fn validation(message: impl Into<String>) -> OnboardingError {
    onb_error(FailureCategory::Validation, message)
}

/// Guidance appended to every post-mutation failure. The wording is definite
/// rather than hedged because retention is deterministic on every failure
/// path: initialization never deletes artifacts after the datastore mutation
/// window opens, so the owner key, anchors, recovery material, and datastore
/// remain together for non-destructive inspection.
const RETAINED_GUIDANCE: &str = "initialization did not complete after datastore mutation began; protected artifacts were retained together and nothing was deleted. Run the non-destructive incomplete setup inspection before retrying or removing any artifact";

/// Reconciles a failure that occurred after the datastore mutation window
/// opened.
///
/// Only a failure already classified as outcome-uncertain by the storage or
/// publication boundary stays ambiguous: the mutating operation may have
/// committed, so the installation can be partially or even fully applied.
/// Engine-level connection or conflict failures are definite at this layer —
/// storage implementations are required to map genuinely uncertain mutation
/// commit outcomes to the ambiguous store error themselves — so blurring them
/// into ambiguous would misstate the evidence.
///
/// Cryptographic authentication failure keeps its security-significant
/// category because integrity evidence must not be blurred into ordinary
/// incompleteness; the appended guidance still makes the post-mutation state
/// explicit.
///
/// Every other failure is a definite incomplete initialization: completion
/// publication never occurred, and the partial protected state is retained
/// for diagnosis exactly as it was left.
fn post_mutation_failure(error: &OnboardingError) -> OnboardingError {
    match error.category {
        FailureCategory::Ambiguous => onb_error(
            FailureCategory::Ambiguous,
            format!(
                "{}; the outcome of the last write operation is uncertain and initialization may be partially or fully applied; protected artifacts were retained and nothing was deleted. Run the non-destructive incomplete setup inspection before retrying or removing any artifact",
                error.message
            ),
        ),
        FailureCategory::Authentication => onb_error(
            FailureCategory::Authentication,
            format!("{}; {RETAINED_GUIDANCE}", error.message),
        ),
        _ => onb_error(
            FailureCategory::Incomplete,
            format!("{}; {RETAINED_GUIDANCE}", error.message),
        ),
    }
}

fn post_mutation_result<T>(result: Result<T, OnboardingError>) -> Result<T, OnboardingError> {
    result.map_err(|error| post_mutation_failure(&error))
}

#[derive(Debug, Clone, PartialEq)]
pub enum StorageSelection {
    File {
        data_file: String,
    },
    MongoDb {
        database: String,
        database_collection: String,
        vault_collection: String,
        allow_insecure_transport: bool,
    },
}

#[derive(Debug)]
pub struct InitializationRequest {
    pub profile_id: Option<String>,
    pub storage: StorageSelection,
    pub key_file: String,
    pub recovery_file: String,
    pub vault_name: String,
    pub master_passphrase: SecretString,
    pub master_passphrase_confirmation: SecretString,
    pub recovery_passphrase: SecretString,
    pub recovery_passphrase_confirmation: SecretString,
    pub mongo_uri: Option<SecretString>,
    pub config_dir: Option<String>,
}

/// Artifact-location hints for incomplete-installation inspection.
///
/// No passphrase or key material is accepted. For MongoDB storage, the
/// optional deployment URI is a secret used only in memory to inspect
/// server-side encrypted documents; without it the server state is reported
/// as unknown rather than inferred. Explicit non-secret hints take precedence
/// over a registered profile so an interface can inspect the exact interrupted
/// attempt.
#[derive(Debug, Default)]
pub struct IncompleteInspectionRequest {
    pub profile_id: Option<String>,
    pub storage: Option<StorageSelection>,
    pub key_file: Option<String>,
    pub recovery_file: Option<String>,
    pub config_dir: Option<String>,
    pub mongo_uri: Option<SecretString>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitializationPreview {
    pub profile_id: String,
    pub storage_type: String,
    pub storage_location: String,
    pub key_file: String,
    pub recovery_file: String,
    pub vault_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressEvent {
    pub stage: &'static str,
    pub sequence: u32,
    pub total: u32,
}

pub type ProgressSink<'a> = dyn FnMut(ProgressEvent) + 'a;

pub trait CancellationToken {
    fn cancelled(&self) -> bool;
}

// Constructed only by the non-Unix CLI cancellation fallback and by tests on
// Unix. The cfg-dependent production constructor is invisible to dead-code
// analysis on this host, so the allowance is platform-configuration-specific.
#[allow(dead_code)]
pub struct NeverCancelled;
impl CancellationToken for NeverCancelled {
    fn cancelled(&self) -> bool {
        false
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitializationVerification {
    pub datastore_readback: bool,
    pub owner_key_opened: bool,
    pub recovery_kit_opened: bool,
    pub revision_anchors_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitializationReceipt {
    pub profile_id: String,
    pub database_id: String,
    pub vault_id: String,
    pub key_slot_id: String,
    pub recovery_slot_id: String,
    pub recovery_ready: bool,
    pub verification: InitializationVerification,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactConsistency {
    Consistent,
    Inconsistent,
    Unknown,
}

impl ArtifactConsistency {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Consistent => "consistent",
            Self::Inconsistent => "inconsistent",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MongoServerState {
    NotApplicable,
    UnknownUriAbsent,
    UnknownIdentityUnavailable,
    ConflictingDatabaseIdentities,
    UnknownInaccessible,
    Absent,
    RevisionZero,
    RevisionOne,
    RevisionTwo,
    Malformed,
    Mismatched,
    MultipleOrAmbiguous,
}

impl MongoServerState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotApplicable => "not-applicable",
            Self::UnknownUriAbsent => "unknown-uri-absent",
            Self::UnknownIdentityUnavailable => "unknown-identity-unavailable",
            Self::ConflictingDatabaseIdentities => "conflicting-database-identities",
            Self::UnknownInaccessible => "unknown-inaccessible",
            Self::Absent => "absent",
            Self::RevisionZero => "revision-0",
            Self::RevisionOne => "revision-1",
            Self::RevisionTwo => "revision-2",
            Self::Malformed => "malformed",
            Self::Mismatched => "mismatched",
            Self::MultipleOrAmbiguous => "multiple-or-ambiguous",
        }
    }

    pub const fn unknown_state(self) -> bool {
        matches!(
            self,
            Self::UnknownUriAbsent
                | Self::UnknownIdentityUnavailable
                | Self::ConflictingDatabaseIdentities
                | Self::UnknownInaccessible
        )
    }

    pub const fn artifact_present(self) -> bool {
        matches!(
            self,
            Self::RevisionZero
                | Self::RevisionOne
                | Self::RevisionTwo
                | Self::Malformed
                | Self::Mismatched
                | Self::MultipleOrAmbiguous
        )
    }

    pub const fn revision(self) -> Option<u64> {
        match self {
            Self::RevisionZero => Some(0),
            Self::RevisionOne => Some(1),
            Self::RevisionTwo => Some(2),
            _ => None,
        }
    }
}

/// Non-secret server-side MongoDB observation. All counts are bounded by the
/// storage inspection scan; they are evidence for classification, not an
/// unbounded inventory of a shared deployment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MongoServerInspection {
    pub state: MongoServerState,
    pub database_revision: Option<u64>,
    pub database_records_observed: Option<usize>,
    pub malformed_database_records_observed: Option<usize>,
    pub vault_records_observed: Option<usize>,
    pub malformed_vault_records_observed: Option<usize>,
}

impl MongoServerInspection {
    fn with_state(state: MongoServerState) -> Self {
        Self {
            state,
            database_revision: state.revision(),
            database_records_observed: None,
            malformed_database_records_observed: None,
            vault_records_observed: None,
            malformed_vault_records_observed: None,
        }
    }

    fn scanned(
        state: MongoServerState,
        database_revision: Option<u64>,
        contents: &crate::modules::database::store::StoreInspection,
    ) -> Self {
        Self {
            state,
            database_revision,
            database_records_observed: Some(contents.database_records.len()),
            malformed_database_records_observed: Some(contents.malformed_database_records),
            vault_records_observed: Some(contents.vault_records.len()),
            malformed_vault_records_observed: Some(contents.malformed_vault_records),
        }
    }

    pub const fn unknown_state(&self) -> bool {
        self.state.unknown_state()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncompleteInspection {
    pub data_file: PathOccupant,
    pub key_file: PathOccupant,
    pub recovery_file: PathOccupant,
    pub anchor_file: PathOccupant,
    pub recovery_anchor_file: PathOccupant,
    pub lock_file: PathOccupant,
    pub data_file_path: Option<String>,
    pub key_file_path: String,
    pub recovery_file_path: String,
    pub anchor_file_path: String,
    pub recovery_anchor_file_path: String,
    pub lock_file_path: Option<String>,
    pub data_consistency: ArtifactConsistency,
    pub key_consistency: ArtifactConsistency,
    pub recovery_consistency: ArtifactConsistency,
    pub anchor_consistency: ArtifactConsistency,
    pub recovery_anchor_consistency: ArtifactConsistency,
    pub profile_registered: bool,
    pub datastore_kind: &'static str,
    pub mongo_server_inspection: MongoServerInspection,
    pub assessment: &'static str,
}

#[derive(Debug)]
enum StructuralParse<T> {
    Unavailable,
    Malformed,
    Parsed(T),
}

impl<T> StructuralParse<T> {
    fn parsed(&self) -> Option<&T> {
        match self {
            Self::Parsed(value) => Some(value),
            Self::Unavailable | Self::Malformed => None,
        }
    }
}

enum StructuralBytes {
    NotProtected,
    ReadFailed,
    Bytes(Vec<u8>),
}

fn parse_structural<T>(
    bytes: StructuralBytes,
    parse: impl FnOnce(&[u8]) -> Option<T>,
) -> StructuralParse<T> {
    match bytes {
        StructuralBytes::NotProtected => StructuralParse::Unavailable,
        StructuralBytes::ReadFailed => StructuralParse::Malformed,
        StructuralBytes::Bytes(bytes) => {
            parse(&bytes).map_or(StructuralParse::Malformed, StructuralParse::Parsed)
        }
    }
}

#[derive(Debug)]
struct KeyStructural {
    database_id: String,
    key_slot_id: String,
}

#[derive(Debug)]
struct RecoveryStructural {
    database_id: String,
    recovery_slot_id: String,
}

#[derive(Debug)]
struct VaultHeadStructural {
    id: String,
    revision: u64,
    metadata_digest: String,
}

#[derive(Debug)]
struct ContainerStructural {
    database_id: String,
    owner_slot_id: String,
    recovery_slot_ids: Vec<String>,
    revision: u64,
    catalog_metadata_digest: String,
    vault_heads: Vec<VaultHeadStructural>,
}

#[derive(Debug)]
struct AnchorStructural {
    database_id: String,
    database_revision: u64,
    catalog_metadata_digest: String,
    vault_heads: Vec<VaultHeadStructural>,
}

fn parse_container_structural(bytes: &[u8]) -> Option<ContainerStructural> {
    let container = container_from_bytes(bytes)?;
    Some(ContainerStructural {
        database_id: container.database.id.clone(),
        owner_slot_id: container.database.key_slot.id.clone(),
        recovery_slot_ids: container
            .database
            .recovery_slots
            .iter()
            .map(|slot| slot.id.clone())
            .collect(),
        revision: container.database.revision,
        catalog_metadata_digest: container.database.catalog_metadata_digest.clone(),
        vault_heads: container
            .vaults
            .iter()
            .map(|vault| VaultHeadStructural {
                id: vault.id.clone(),
                revision: vault.revision,
                metadata_digest: vault.payload_metadata_digest.clone(),
            })
            .collect(),
    })
}

fn container_structural_from_documents(
    database: &crate::modules::database::documents::DatabaseDocument,
    vaults: &[crate::modules::database::documents::VaultDocument],
) -> ContainerStructural {
    ContainerStructural {
        database_id: database.id.clone(),
        owner_slot_id: database.key_slot.id.clone(),
        recovery_slot_ids: database
            .recovery_slots
            .iter()
            .map(|slot| slot.id.clone())
            .collect(),
        revision: database.revision,
        catalog_metadata_digest: database.catalog_metadata_digest.clone(),
        vault_heads: vaults
            .iter()
            .map(|vault| VaultHeadStructural {
                id: vault.id.clone(),
                revision: vault.revision,
                metadata_digest: vault.payload_metadata_digest.clone(),
            })
            .collect(),
    }
}

fn vault_matches_initialization_shape(
    vault: &crate::modules::database::documents::VaultDocument,
    database_id: &str,
) -> bool {
    vault.database_id == database_id && vault.database_revision == 1 && vault.revision == 0
}

/// Returns the exact initialization lifecycle revision encoded by the
/// database catalog and vault heads. Initialization publishes revision zero
/// with no vaults, advances revision one while inserting the initial vault,
/// then publishes revision two after the recovery slot is committed. Any
/// other catalog shape is inconsistent with initialization and must not be
/// relabeled as a coherent lifecycle stage.
fn initialization_revision_shape(
    database: &crate::modules::database::documents::DatabaseDocument,
    vaults: &[crate::modules::database::documents::VaultDocument],
) -> Option<u64> {
    let valid_vaults = vaults
        .iter()
        .all(|vault| vault_matches_initialization_shape(vault, &database.id));
    match database.revision {
        0 if database.recovery_slots.is_empty() && vaults.is_empty() => Some(0),
        1 if database.recovery_slots.is_empty() && vaults.len() == 1 && valid_vaults => Some(1),
        2 if database.recovery_slots.len() == 1 && vaults.len() == 1 && valid_vaults => Some(2),
        _ => None,
    }
}

fn lifecycle_state(revision: u64) -> MongoServerState {
    match revision {
        0 => MongoServerState::RevisionZero,
        1 => MongoServerState::RevisionOne,
        2 => MongoServerState::RevisionTwo,
        _ => MongoServerState::Mismatched,
    }
}

/// Classifies a bounded collection scan without relying on exact-id reads.
/// Exact reads cannot distinguish absence from duplicate/foreign records in a
/// shared collection; this classifier fails closed whenever bounded evidence
/// is ambiguous.
fn classify_mongodb_scan(
    contents: &StoreInspection,
    database_id: &str,
) -> (MongoServerInspection, StructuralParse<ContainerStructural>) {
    if contents.malformed_database_records > 0 || contents.malformed_vault_records > 0 {
        return (
            MongoServerInspection::scanned(MongoServerState::Malformed, None, contents),
            StructuralParse::Unavailable,
        );
    }
    if contents.database_records.len() > 1 || contents.vault_records.len() > 1 {
        return (
            MongoServerInspection::scanned(MongoServerState::MultipleOrAmbiguous, None, contents),
            StructuralParse::Unavailable,
        );
    }
    if contents.database_records.is_empty() && contents.vault_records.is_empty() {
        return (
            MongoServerInspection::scanned(MongoServerState::Absent, None, contents),
            StructuralParse::Unavailable,
        );
    }
    let valid_references_target = contents
        .database_records
        .iter()
        .all(|database| database.id == database_id)
        && contents
            .vault_records
            .iter()
            .all(|vault| vault.database_id == database_id);
    if !valid_references_target {
        return (
            MongoServerInspection::scanned(MongoServerState::Mismatched, None, contents),
            StructuralParse::Unavailable,
        );
    }
    let Some(database) = contents.database_records.first() else {
        // Vault-only state cannot be a coherent initialization lifecycle even
        // when the vault points at the target identity.
        return (
            MongoServerInspection::scanned(MongoServerState::Mismatched, None, contents),
            StructuralParse::Unavailable,
        );
    };
    let Some(revision) = initialization_revision_shape(database, &contents.vault_records) else {
        return (
            MongoServerInspection::scanned(
                MongoServerState::Mismatched,
                Some(database.revision),
                contents,
            ),
            StructuralParse::Unavailable,
        );
    };
    (
        MongoServerInspection::scanned(
            lifecycle_state(revision),
            Some(database.revision),
            contents,
        ),
        StructuralParse::Parsed(container_structural_from_documents(
            database,
            &contents.vault_records,
        )),
    )
}

fn parse_anchor_structural(bytes: &[u8]) -> Option<AnchorStructural> {
    let (metadata, _) = revision_anchor_parse(bytes)?;
    let heads_object = metadata.get("vaultHeads")?.as_object()?;
    let mut vault_heads = Vec::with_capacity(heads_object.len());
    for (id, head) in heads_object {
        let object = head.as_object()?;
        if object.len() != 2 {
            return None;
        }
        vault_heads.push(VaultHeadStructural {
            id: id.clone(),
            revision: object.get("revision")?.as_u64()?,
            metadata_digest: object.get("metadataDigest")?.as_str()?.to_owned(),
        });
    }
    Some(AnchorStructural {
        database_id: metadata.get("databaseId")?.as_str()?.to_owned(),
        database_revision: metadata.get("databaseRevision")?.as_u64()?,
        catalog_metadata_digest: metadata.get("catalogMetadataDigest")?.as_str()?.to_owned(),
        vault_heads,
    })
}

fn anchor_matches_container(anchor: &AnchorStructural, container: &ContainerStructural) -> bool {
    if anchor.database_id != container.database_id
        || anchor.database_revision != container.revision
        || anchor.catalog_metadata_digest != container.catalog_metadata_digest
        || anchor.vault_heads.len() != container.vault_heads.len()
    {
        return false;
    }
    container.vault_heads.iter().all(|vault| {
        anchor.vault_heads.iter().any(|head| {
            head.id == vault.id
                && head.revision == vault.revision
                && head.metadata_digest == vault.metadata_digest
        })
    })
}

struct StructuralEvidence<'a> {
    container: &'a StructuralParse<ContainerStructural>,
    key: &'a StructuralParse<KeyStructural>,
    recovery: &'a StructuralParse<RecoveryStructural>,
    anchor: &'a StructuralParse<AnchorStructural>,
    recovery_anchor: &'a StructuralParse<AnchorStructural>,
    profile_database_id: Option<&'a str>,
}

fn profile_conflicts(profile_database_id: Option<&str>, candidate: &str) -> bool {
    profile_database_id.is_some_and(|profile| profile != candidate)
}

fn container_reference_conflicts(
    evidence: &StructuralEvidence,
    container: &ContainerStructural,
) -> bool {
    if profile_conflicts(evidence.profile_database_id, &container.database_id) {
        return true;
    }
    if let Some(key) = evidence.key.parsed()
        && (key.database_id != container.database_id || key.key_slot_id != container.owner_slot_id)
    {
        return true;
    }
    if let Some(recovery) = evidence.recovery.parsed()
        && (recovery.database_id != container.database_id
            || !container
                .recovery_slot_ids
                .contains(&recovery.recovery_slot_id))
    {
        return true;
    }
    for anchor in [evidence.anchor.parsed(), evidence.recovery_anchor.parsed()]
        .into_iter()
        .flatten()
    {
        if !anchor_matches_container(anchor, container) {
            return true;
        }
    }
    false
}

fn container_has_independent_match(
    evidence: &StructuralEvidence,
    container: &ContainerStructural,
) -> bool {
    evidence.profile_database_id == Some(container.database_id.as_str())
        || evidence.key.parsed().is_some_and(|key| {
            key.database_id == container.database_id && key.key_slot_id == container.owner_slot_id
        })
        || evidence.recovery.parsed().is_some_and(|recovery| {
            recovery.database_id == container.database_id
                && container
                    .recovery_slot_ids
                    .contains(&recovery.recovery_slot_id)
        })
        || [evidence.anchor.parsed(), evidence.recovery_anchor.parsed()]
            .into_iter()
            .flatten()
            .any(|anchor| anchor_matches_container(anchor, container))
}

fn data_consistency(evidence: &StructuralEvidence) -> ArtifactConsistency {
    match evidence.container {
        StructuralParse::Malformed => ArtifactConsistency::Inconsistent,
        StructuralParse::Unavailable => ArtifactConsistency::Unknown,
        StructuralParse::Parsed(container) => {
            if container_reference_conflicts(evidence, container) {
                ArtifactConsistency::Inconsistent
            } else if container_has_independent_match(evidence, container) {
                ArtifactConsistency::Consistent
            } else {
                ArtifactConsistency::Unknown
            }
        }
    }
}

fn key_consistency(evidence: &StructuralEvidence) -> ArtifactConsistency {
    match evidence.key {
        StructuralParse::Malformed => ArtifactConsistency::Inconsistent,
        StructuralParse::Unavailable => ArtifactConsistency::Unknown,
        StructuralParse::Parsed(key) => {
            if profile_conflicts(evidence.profile_database_id, &key.database_id) {
                return ArtifactConsistency::Inconsistent;
            }
            match evidence.container.parsed() {
                Some(container)
                    if key.database_id == container.database_id
                        && key.key_slot_id == container.owner_slot_id =>
                {
                    ArtifactConsistency::Consistent
                }
                Some(_) => ArtifactConsistency::Inconsistent,
                None => ArtifactConsistency::Unknown,
            }
        }
    }
}

fn recovery_consistency(evidence: &StructuralEvidence) -> ArtifactConsistency {
    match evidence.recovery {
        StructuralParse::Malformed => ArtifactConsistency::Inconsistent,
        StructuralParse::Unavailable => ArtifactConsistency::Unknown,
        StructuralParse::Parsed(recovery) => {
            if profile_conflicts(evidence.profile_database_id, &recovery.database_id) {
                return ArtifactConsistency::Inconsistent;
            }
            match evidence.container.parsed() {
                Some(container)
                    if recovery.database_id == container.database_id
                        && container
                            .recovery_slot_ids
                            .contains(&recovery.recovery_slot_id) =>
                {
                    ArtifactConsistency::Consistent
                }
                Some(_) => ArtifactConsistency::Inconsistent,
                None => ArtifactConsistency::Unknown,
            }
        }
    }
}

fn anchor_structure_consistency(
    anchor: &StructuralParse<AnchorStructural>,
    evidence: &StructuralEvidence,
) -> ArtifactConsistency {
    match anchor {
        StructuralParse::Malformed => ArtifactConsistency::Inconsistent,
        StructuralParse::Unavailable => ArtifactConsistency::Unknown,
        StructuralParse::Parsed(anchor) => {
            if profile_conflicts(evidence.profile_database_id, &anchor.database_id) {
                return ArtifactConsistency::Inconsistent;
            }
            match evidence.container.parsed() {
                Some(container) if anchor_matches_container(anchor, container) => {
                    ArtifactConsistency::Consistent
                }
                Some(_) => ArtifactConsistency::Inconsistent,
                None => ArtifactConsistency::Unknown,
            }
        }
    }
}

/// Non-secret configuration of the engine itself.
pub struct OnboardingEngine<'a> {
    pub crypto: &'a dyn CryptoPrimitives,
    pub fs: &'a dyn ProtectedFileSystemPort,
    pub locking: &'a dyn LockPort,
    pub stores: &'a dyn DatabaseStoreFactoryPort,
    pub clock: &'a dyn crate::core::types::time::Clock,
}

pub(crate) fn validate_identifier(value: &str, field: &str) -> Result<(), OnboardingError> {
    if value.is_empty() || value.len() > 128 {
        return Err(validation(format!("{field} must be 1-128 characters")));
    }
    let mut chars = value.chars();
    let first = chars.next().unwrap_or(' ');
    if !first.is_ascii_alphanumeric() {
        return Err(validation(format!(
            "{field} must start with an alphanumeric character"
        )));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '-')) {
        return Err(validation(format!("{field} contains invalid characters")));
    }
    Ok(())
}

fn validate_passphrase(
    passphrase: &SecretString,
    field: &str,
    minimum_bytes: usize,
) -> Result<(), OnboardingError> {
    let text = passphrase.expose_secret();
    let bytes = text.as_bytes();
    if bytes.len() < minimum_bytes {
        return Err(validation(format!(
            "{field} must be at least {minimum_bytes} bytes"
        )));
    }
    if bytes.len() > 1_048_576 {
        return Err(validation(format!("{field} exceeds the maximum length")));
    }
    if text.contains(['\r', '\n', '\0']) {
        return Err(validation(format!(
            "{field} must be a single line without NUL or line-break characters"
        )));
    }
    Ok(())
}

fn validate_label(value: &str, field: &str) -> Result<(), OnboardingError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(validation(format!(
            "{field} must be 1-256 non-whitespace bytes"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(validation(format!(
            "{field} must not contain control characters"
        )));
    }
    Ok(())
}

pub(crate) fn validate_mongo_name(
    value: &str,
    field: &str,
    max: usize,
) -> Result<(), OnboardingError> {
    if value.is_empty() || value.len() > max {
        return Err(validation(format!("{field} must be 1-{max} characters")));
    }
    if !value
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(validation(format!(
            "{field} may contain only [A-Za-z0-9_-]"
        )));
    }
    Ok(())
}

fn anchor_path_for(key_file: &str) -> String {
    format!("{key_file}.database-anchor")
}

fn recovery_anchor_path_for(recovery_file: &str) -> String {
    format!("{recovery_file}.database-anchor")
}

fn lock_path_for(data_file: &str) -> String {
    // Initialization holds the transition-level lock for the whole multi-step
    // storage/anchor sequence. Individual store mutations use `<data>.lock`.
    format!("{data_file}.transition.lock")
}

impl OnboardingEngine<'_> {
    fn protected(&self, path: &str) -> Result<ProtectedPathBuf, OnboardingError> {
        ProtectedPathBuf::new(path).map_err(|_| validation(format!("path is invalid: {path}")))
    }

    fn registry_path(&self, config_dir: Option<&str>) -> Result<ProtectedPathBuf, OnboardingError> {
        let base = config_dir.map_or_else(default_config_dir, PathBuf::from);
        let path = base.join("profiles.json");
        ProtectedPathBuf::new(path).map_err(|_| validation("registry path is invalid"))
    }

    fn read_registry(&self, path: &ProtectedPathBuf) -> Result<ProfileRegistry, OnboardingError> {
        match self.fs.read_owner_only_file(
            path,
            crate::modules::profile::registry::PROFILE_REGISTRY_MAX_BYTES,
        ) {
            Ok(bytes) => registry_from_bytes(&bytes)
                .map_err(|_| onb_error(FailureCategory::Storage, "profile registry is malformed")),
            Err(e) if e.kind() == ProtectionErrorKind::NotFound => Ok(ProfileRegistry {
                current: None,
                profiles: vec![],
            }),
            Err(_) => Err(onb_error(
                FailureCategory::Storage,
                "profile registry cannot be read safely",
            )),
        }
    }

    /// Validates the full initialization request without side effects.
    fn validate_passphrase_inputs(request: &InitializationRequest) -> Result<(), OnboardingError> {
        validate_passphrase(&request.master_passphrase, "master passphrase", 8)?;
        validate_passphrase(&request.recovery_passphrase, "recovery passphrase", 16)?;
        if request.master_passphrase.expose_secret()
            != request.master_passphrase_confirmation.expose_secret()
        {
            return Err(validation("master passphrase confirmation does not match"));
        }
        if request.recovery_passphrase.expose_secret()
            != request.recovery_passphrase_confirmation.expose_secret()
        {
            return Err(validation(
                "recovery passphrase confirmation does not match",
            ));
        }
        if request.master_passphrase.expose_secret() == request.recovery_passphrase.expose_secret()
        {
            return Err(validation("master and recovery passphrases must differ"));
        }
        Ok(())
    }

    /// Advisory deterministic passphrase strength feedback. This is not an
    /// entropy proof and never relaxes the byte-length/confirmation policy.
    /// Feedback is static and never includes passphrase content.
    #[must_use]
    pub fn passphrase_strength(passphrase: &SecretString) -> serde_json::Value {
        let text = passphrase.expose_secret();
        let byte_len = text.len();
        let mut lower = false;
        let mut upper = false;
        let mut digit = false;
        let mut symbol = false;
        let mut whitespace = false;
        let mut max_run = 1usize;
        let mut run = 1usize;
        let mut previous = None;
        for ch in text.chars() {
            lower |= ch.is_lowercase();
            upper |= ch.is_uppercase();
            digit |= ch.is_ascii_digit();
            symbol |= !ch.is_alphanumeric() && !ch.is_whitespace();
            whitespace |= ch.is_whitespace();
            if Some(ch) == previous {
                run += 1;
            } else {
                run = 1;
            }
            max_run = max_run.max(run);
            previous = Some(ch);
        }
        let classes = usize::from(lower)
            + usize::from(upper)
            + usize::from(digit)
            + usize::from(symbol)
            + usize::from(whitespace);
        let repetitive = max_run >= 4
            || (byte_len >= 8
                && text
                    .chars()
                    .all(|ch| ch == text.chars().next().unwrap_or(' ')));
        let mut score = if byte_len < 16 {
            0
        } else if byte_len < 24 {
            1
        } else if byte_len < 32 {
            2
        } else if byte_len < 48 {
            3
        } else {
            4
        };
        if classes <= 1 {
            score = score.min(1);
        }
        if repetitive {
            score = score.min(1);
        }
        let label = ["very-weak", "weak", "fair", "strong", "excellent"][score];
        let mut feedback = Vec::new();
        if byte_len < 24 {
            feedback.push("Use at least 24 bytes for a stronger passphrase.");
        }
        if classes <= 2 {
            feedback.push("Mix character types or use a multi-word passphrase.");
        }
        if repetitive {
            feedback.push("Avoid repeated characters or simple repetition.");
        }
        if feedback.is_empty() {
            feedback.push("Length and variety are acceptable; memorize it and store recovery material separately.");
        }
        json!({
            "score": score,
            "label": label,
            "feedback": feedback,
        })
    }

    /// Generates a passphrase that embeds one memorable 8-character reference
    /// word inside cryptographically random characters.
    ///
    /// The random parts come from the operating-system random source and
    /// include lower case, upper case, digits, and symbols. The reference word
    /// only aids memory; the entropy of the result is carried by the random
    /// characters, so the word never weakens the generated length policy.
    ///
    /// # Errors
    /// Returns a validation error when the reference word is not exactly eight
    /// letters or digits or the length is outside the supported range, and an
    /// internal error when the operating-system random source is unavailable.
    pub fn generate_passphrase(
        reference: &str,
        length: usize,
    ) -> Result<SecretString, OnboardingError> {
        validate_reference_word(reference)?;
        if !(GENERATED_PASSPHRASE_MIN_BYTES..=GENERATED_PASSPHRASE_MAX_BYTES).contains(&length) {
            return Err(validation(format!(
                "generated passphrase length must be {GENERATED_PASSPHRASE_MIN_BYTES} to {GENERATED_PASSPHRASE_MAX_BYTES} bytes"
            )));
        }
        for _attempt in 0..GENERATOR_ATTEMPTS {
            let mut characters = Vec::with_capacity(length);
            characters.push(generator_pick(GENERATOR_UPPER)?);
            characters.push(generator_pick(GENERATOR_LOWER)?);
            characters.push(generator_pick(GENERATOR_DIGITS)?);
            characters.push(generator_pick(GENERATOR_SYMBOLS)?);
            while characters.len() < length - reference.len() {
                characters.push(generator_pick(GENERATOR_MIXED)?);
            }
            let insert_at = generator_index(characters.len() + 1)?;
            characters.splice(insert_at..insert_at, reference.bytes());
            if generator_max_run(&characters) < 4 {
                let text = String::from_utf8(characters).map_err(|_| {
                    onb_error(
                        FailureCategory::Internal,
                        "generated passphrase encoding failed",
                    )
                })?;
                return Ok(SecretString::new(text));
            }
        }
        Err(onb_error(
            FailureCategory::Internal,
            "could not generate a passphrase without a long repeated run",
        ))
    }

    /// Derived artifacts are part of the destination contract. Rejects
    /// lexical or canonical collisions among the datastore, lock file,
    /// owner key, recovery kit, both revision anchors, and the profile
    /// registry before any protected artifact is created.
    fn validate_artifact_collisions(
        &self,
        request: &InitializationRequest,
    ) -> Result<(), OnboardingError> {
        let mut artifact_paths = vec![
            ("key file", request.key_file.clone()),
            ("recovery file", request.recovery_file.clone()),
            ("key anchor", anchor_path_for(&request.key_file)),
            (
                "recovery anchor",
                recovery_anchor_path_for(&request.recovery_file),
            ),
        ];
        if let StorageSelection::File { data_file } = &request.storage {
            artifact_paths.push(("data file", data_file.clone()));
            artifact_paths.push(("data mutation lock", format!("{data_file}.lock")));
            artifact_paths.push(("data transition lock", lock_path_for(data_file)));
        }
        if let Ok(registry) = self.registry_path(request.config_dir.as_deref()) {
            let operational = self
                .fs
                .canonicalize_operational(registry.as_path())
                .unwrap_or_else(|_| registry.as_path().to_path_buf());
            artifact_paths.push((
                "profile registry",
                operational.to_string_lossy().into_owned(),
            ));
            artifact_paths.push((
                "initialization lock",
                format!("{}.initialization.lock", operational.display()),
            ));
        }
        let mut canonical_paths = Vec::with_capacity(artifact_paths.len());
        for (name, path) in artifact_paths {
            let canonical = self
                .fs
                .canonicalize_for_comparison(std::path::Path::new(&path))
                .map_err(|_| validation(format!("{name} path is invalid")))?;
            canonical_paths.push((name, canonical));
        }
        for left in 0..canonical_paths.len() {
            for right in (left + 1)..canonical_paths.len() {
                if canonical_paths[left].1 == canonical_paths[right].1 {
                    return Err(validation(format!(
                        "{} and {} must be distinct paths",
                        canonical_paths[left].0, canonical_paths[right].0
                    )));
                }
            }
        }
        Ok(())
    }

    fn validate_file_destinations(
        &self,
        data_file: &str,
        key_file: &str,
        recovery_file: &str,
    ) -> Result<(), OnboardingError> {
        if data_file.trim().is_empty() {
            return Err(validation("data file path is empty"));
        }
        let canonical_data = self
            .fs
            .canonicalize_for_comparison(std::path::Path::new(data_file))
            .map_err(|_| validation("data file path is invalid"))?;
        for (other, name) in [(key_file, "key file"), (recovery_file, "recovery file")] {
            let canonical_other = self
                .fs
                .canonicalize_for_comparison(std::path::Path::new(other))
                .map_err(|_| validation(format!("{name} path is invalid")))?;
            if canonical_data == canonical_other {
                return Err(validation(format!(
                    "data file and {name} must be distinct paths"
                )));
            }
        }
        let canonical_key = self
            .fs
            .canonicalize_for_comparison(std::path::Path::new(key_file))
            .map_err(|_| validation("key file path is invalid"))?;
        let canonical_recovery = self
            .fs
            .canonicalize_for_comparison(std::path::Path::new(recovery_file))
            .map_err(|_| validation("recovery file path is invalid"))?;
        if canonical_key == canonical_recovery {
            return Err(validation(
                "key file and recovery file must be distinct paths",
            ));
        }
        Ok(())
    }

    pub fn validate_request(&self, request: &InitializationRequest) -> Result<(), OnboardingError> {
        let profile_id = request.profile_id.as_deref().unwrap_or("default");
        validate_identifier(profile_id, "profile id")?;
        validate_label(&request.vault_name, "vault name")?;
        Self::validate_passphrase_inputs(request)?;

        self.validate_artifact_collisions(request)?;
        match &request.storage {
            StorageSelection::File { data_file } => {
                self.validate_file_destinations(
                    data_file,
                    &request.key_file,
                    &request.recovery_file,
                )?;
            }
            StorageSelection::MongoDb {
                database,
                database_collection,
                vault_collection,
                allow_insecure_transport,
            } => {
                validate_mongo_name(database, "database name", 63)?;
                validate_mongo_name(database_collection, "database collection", 64)?;
                validate_mongo_name(vault_collection, "vault collection", 64)?;
                if database_collection == vault_collection {
                    return Err(validation("database and vault collections must differ"));
                }
                let Some(uri) = &request.mongo_uri else {
                    return Err(validation("mongodb storage requires a connection URI"));
                };
                self.stores
                    .validate_mongo_transport(uri.expose_secret(), *allow_insecure_transport)
                    .map_err(|_| {
                        onb_error(
                            FailureCategory::Connection,
                            "MongoDB connection string is invalid or uses insecure remote transport without explicit opt-in",
                        )
                    })?;
            }
        }
        Ok(())
    }

    pub fn onboarding_defaults(&self) -> serde_json::Value {
        let directory = default_data_dir();
        let join = |name: &str| directory.join(name).to_string_lossy().into_owned();
        json!({
            "profileId": "default",
            "dataFile": join("kavrix.vault"),
            "keyFile": join("kavrix.key"),
            "recoveryFile": join("kavrix.recovery"),
            "vaultName": "Personal",
            "database": "kavrix",
            "databaseCollection": "kavrix_databases",
            "vaultCollection": "kavrix_vaults",
            "allowInsecureTransport": false,
        })
    }

    pub fn onboarding_status(&self, config_dir: Option<&str>) -> serde_json::Value {
        let registry_path = self.registry_path(config_dir);
        let (profiles, current, current_entry) = match registry_path {
            Ok(path) => match self.read_registry(&path) {
                Ok(registry) => {
                    let current_entry = registry
                        .current
                        .as_deref()
                        .and_then(|id| registry.profiles.iter().find(|p| p.id == id))
                        .or_else(|| {
                            if registry.profiles.len() == 1 {
                                registry.profiles.first()
                            } else {
                                None
                            }
                        })
                        .cloned();
                    (
                        registry
                            .profiles
                            .iter()
                            .map(|p| p.id.clone())
                            .collect::<Vec<_>>(),
                        registry.current,
                        current_entry,
                    )
                }
                Err(_) => (vec![], None, None),
            },
            Err(_) => (vec![], None, None),
        };
        // A registry entry records intent; only the filesystem proves the
        // vault and owner key files are actually on this computer. Report
        // verified presence for the resolved current profile so interfaces
        // never claim a missing file is stored. MongoDB routing and
        // unresolvable profiles report null ("not applicable").
        let inspect_present = |path: &str, protected_only: bool| -> bool {
            ProtectedPathBuf::new(path)
                .ok()
                .and_then(|candidate| self.fs.inspect_path(&candidate).ok())
                .is_some_and(|occupant| match occupant {
                    PathOccupant::ProtectedFile { .. } => true,
                    PathOccupant::ExposedFile { .. } => !protected_only,
                    _ => false,
                })
        };
        let (storage_file_present, key_file_present) = match &current_entry {
            Some(entry) => {
                let storage_present = match &entry.storage {
                    ProfileStorage::File { data_file } => Some(inspect_present(data_file, false)),
                    ProfileStorage::MongoDb { .. } => None,
                };
                (
                    storage_present,
                    Some(inspect_present(&entry.key_file, true)),
                )
            }
            None => (None, None),
        };
        json!({
            "installed": !profiles.is_empty(),
            "profiles": profiles,
            "currentProfile": current,
            "storageFilePresent": storage_file_present,
            "keyFilePresent": key_file_present,
            "version": 1,
        })
    }

    pub fn onboarding_validate_passphrase(
        &self,
        passphrase: &SecretString,
    ) -> Result<(), OnboardingError> {
        validate_passphrase(passphrase, "master passphrase", 8)
    }

    /// Validates a passphrase and its confirmation without side effects.
    pub fn onboarding_validate_passphrase_pair(
        &self,
        passphrase: &SecretString,
        confirmation: &SecretString,
        recovery: bool,
    ) -> Result<(), OnboardingError> {
        let field = if recovery {
            "recovery passphrase"
        } else {
            "master passphrase"
        };
        validate_passphrase(passphrase, field, if recovery { 16 } else { 8 })?;
        if passphrase.expose_secret() != confirmation.expose_secret() {
            return Err(validation(format!("{field} confirmation does not match")));
        }
        Ok(())
    }

    pub fn onboarding_validate_vault(&self, name: &str) -> Result<(), OnboardingError> {
        validate_label(name, "vault name")
    }

    pub fn onboarding_validate_recovery(
        &self,
        recovery: &SecretString,
        master: &SecretString,
    ) -> Result<(), OnboardingError> {
        validate_passphrase(recovery, "recovery passphrase", 16)?;
        if recovery.expose_secret() == master.expose_secret() {
            return Err(validation("master and recovery passphrases must differ"));
        }
        Ok(())
    }

    /// Validates the user-supplied recovery kit destination and independently
    /// protected recovery passphrase without creating persistent state.
    pub fn onboarding_validate_recovery_configuration(
        &self,
        recovery_file: &str,
        passphrase: &SecretString,
        confirmation: &SecretString,
    ) -> Result<(), OnboardingError> {
        self.onboarding_validate_passphrase_pair(passphrase, confirmation, true)?;
        if recovery_file.trim().is_empty() {
            return Err(validation("recovery file path is empty"));
        }
        let path = self.protected(recovery_file)?;
        self.fs.validate_new_file_destination(&path).map_err(|e| {
            onb_error(
                FailureCategory::UnsafeDestination,
                format!("recovery file: {}", e.message()),
            )
        })
    }

    pub fn onboarding_validate_storage(
        &self,
        storage: &StorageSelection,
        mongo_uri: Option<&SecretString>,
    ) -> Result<(), OnboardingError> {
        match storage {
            StorageSelection::File { data_file } => {
                if data_file.trim().is_empty() {
                    return Err(validation("data file path is empty"));
                }
                let path = self.protected(data_file)?;
                self.fs.validate_new_file_destination(&path).map_err(|e| {
                    onb_error(FailureCategory::UnsafeDestination, e.message().to_string())
                })?;
                Ok(())
            }
            StorageSelection::MongoDb {
                database,
                database_collection,
                vault_collection,
                allow_insecure_transport,
            } => {
                validate_mongo_name(database, "database name", 63)?;
                validate_mongo_name(database_collection, "database collection", 64)?;
                validate_mongo_name(vault_collection, "vault collection", 64)?;
                if let Some(uri) = mongo_uri {
                    self.stores
                        .validate_mongo_transport(uri.expose_secret(), *allow_insecure_transport)
                        .map_err(|_| {
                            onb_error(
                                FailureCategory::Connection,
                                "MongoDB connection string is invalid or uses insecure remote transport without explicit opt-in",
                            )
                        })?;
                }
                Ok(())
            }
        }
    }

    pub fn onboarding_test_connection(
        &self,
        uri: &SecretString,
        allow_insecure_transport: bool,
    ) -> serde_json::Value {
        let outcome = self
            .stores
            .probe_mongo(uri.expose_secret(), allow_insecure_transport);
        json!({
            "ok": outcome.ok,
            "transactionCapable": outcome.transaction_capable,
            "detail": outcome.detail,
        })
    }

    /// Validates the complete initialization request and returns the shared,
    /// sanitized execution plan consumed by interface adapters. This operation
    /// performs no I/O beyond side-effect-free structural validation; protected
    /// publication remains exclusive to initialization.
    pub fn onboarding_preview(
        &self,
        request: &InitializationRequest,
    ) -> Result<InitializationPreview, OnboardingError> {
        self.validate_request(request)?;
        let (storage_type, storage_location) = storage_summary(&request.storage);
        Ok(InitializationPreview {
            profile_id: request
                .profile_id
                .clone()
                .unwrap_or_else(|| "default".into()),
            storage_type: storage_type.to_owned(),
            storage_location,
            key_file: request.key_file.clone(),
            recovery_file: request.recovery_file.clone(),
            vault_name: request.vault_name.clone(),
        })
    }

    fn structural_bytes(
        &self,
        path: &str,
        occupant: PathOccupant,
        maximum_bytes: u64,
    ) -> StructuralBytes {
        if !matches!(occupant, PathOccupant::ProtectedFile { .. }) {
            return StructuralBytes::NotProtected;
        }
        let Ok(path) = self.protected(path) else {
            return StructuralBytes::ReadFailed;
        };
        match self.fs.read_owner_only_file(&path, maximum_bytes) {
            Ok(bytes) => StructuralBytes::Bytes(bytes),
            Err(_) => StructuralBytes::ReadFailed,
        }
    }

    /// Performs bounded server-side structural inspection for MongoDB when the
    /// caller explicitly supplies the deployment URI for this operation. The
    /// URI is never copied into the inspection result, artifact location, or
    /// diagnostics. Inspection identity may come only from the protected owner
    /// key or the registered profile; anchors and recovery metadata are binding
    /// evidence but must not create the identity being looked up. Collection
    /// scans are bounded and fail closed on malformed, multiple, foreign, or
    /// lifecycle-inconsistent records.
    fn inspect_mongodb_server_structure(
        &self,
        storage: &StorageSelection,
        database_candidates: &[String],
        mongo_uri: Option<&SecretString>,
    ) -> (
        PathOccupant,
        Option<String>,
        StructuralParse<ContainerStructural>,
        MongoServerInspection,
    ) {
        let StorageSelection::MongoDb {
            database,
            database_collection,
            vault_collection,
            allow_insecure_transport,
        } = storage
        else {
            return (
                PathOccupant::Vacant,
                None,
                StructuralParse::Unavailable,
                MongoServerInspection::with_state(MongoServerState::NotApplicable),
            );
        };
        let unknown = |state: MongoServerState, location: Option<String>| {
            (
                PathOccupant::Vacant,
                location,
                StructuralParse::Unavailable,
                MongoServerInspection::with_state(state),
            )
        };
        let Some(uri) = mongo_uri else {
            return unknown(MongoServerState::UnknownUriAbsent, None);
        };
        if database_candidates.is_empty() {
            return unknown(MongoServerState::UnknownIdentityUnavailable, None);
        }
        if database_candidates.len() != 1 {
            return unknown(MongoServerState::ConflictingDatabaseIdentities, None);
        }
        let database_id = &database_candidates[0];
        let location = format!("mongodb:{database}/{database_collection}/{database_id}");
        let Ok(mut store) = self.stores.mongo_store(
            uri.expose_secret(),
            database,
            database_collection,
            vault_collection,
            *allow_insecure_transport,
        ) else {
            return unknown(
                MongoServerState::UnknownInaccessible,
                Some(location.clone()),
            );
        };
        let contents = match store.inspect_contents() {
            Ok(contents) => contents,
            Err(StoreError::Invalid) => {
                return (
                    PathOccupant::Other,
                    Some(location),
                    StructuralParse::Unavailable,
                    MongoServerInspection::with_state(MongoServerState::Malformed),
                );
            }
            Err(_) => {
                return unknown(
                    MongoServerState::UnknownInaccessible,
                    Some(location.clone()),
                );
            }
        };
        let (inspection, structure) = classify_mongodb_scan(&contents, database_id);
        let occupant = if inspection.state.artifact_present() {
            PathOccupant::Other
        } else {
            PathOccupant::Vacant
        };
        (occupant, Some(location), structure, inspection)
    }

    /// Inspects the artifacts for a real initialization target. Explicit
    /// non-secret hints are preferred; absent storage/key hints may be
    /// recovered only from an existing registry profile. The operation fails
    /// closed rather than guessing custom artifact locations.
    #[allow(clippy::too_many_lines)]
    pub fn onboarding_inspect_incomplete(
        &self,
        query: &IncompleteInspectionRequest,
    ) -> Result<IncompleteInspection, OnboardingError> {
        let registry_path = self.registry_path(query.config_dir.as_deref())?;
        let registry = self.read_registry(&registry_path)?;
        let profile_id = query
            .profile_id
            .clone()
            .or_else(|| registry.current.clone())
            .unwrap_or_else(|| "default".into());
        let profile = registry.profiles.iter().find(|p| p.id == profile_id);
        let storage = query.storage.clone().or_else(|| {
            profile.map(|entry| match &entry.storage {
                ProfileStorage::File { data_file } => StorageSelection::File {
                    data_file: data_file.clone(),
                },
                ProfileStorage::MongoDb {
                    database,
                    database_collection,
                    vault_collection,
                } => StorageSelection::MongoDb {
                    database: database.clone(),
                    database_collection: database_collection.clone(),
                    vault_collection: vault_collection.clone(),
                    allow_insecure_transport: false,
                },
            })
        });
        let key_file = query
            .key_file
            .clone()
            .or_else(|| profile.map(|entry| entry.key_file.clone()));
        let (Some(storage), Some(key_file), Some(recovery_file)) =
            (storage, key_file, query.recovery_file.clone())
        else {
            return Err(validation(
                "insufficient non-secret artifact locations for truthful incomplete-setup inspection",
            ));
        };
        if matches!(storage, StorageSelection::File { .. }) && query.mongo_uri.is_some() {
            return Err(validation(
                "MongoDB inspection URI is accepted only for MongoDB storage",
            ));
        }

        let inspect = |path: &str| -> PathOccupant {
            self.protected(path)
                .and_then(|p| {
                    self.fs
                        .inspect_path(&p)
                        .map_err(|_| validation("inspection failed"))
                })
                .unwrap_or(PathOccupant::Other)
        };
        let key = inspect(&key_file);
        let recovery = inspect(&recovery_file);
        let anchor_path = anchor_path_for(&key_file);
        let recovery_anchor_path = recovery_anchor_path_for(&recovery_file);
        let anchor = inspect(&anchor_path);
        let recovery_anchor = inspect(&recovery_anchor_path);
        let profile_registered = registry.profiles.iter().any(|p| p.id == profile_id);

        let key_structure = parse_structural(
            self.structural_bytes(&key_file, key, KEYFILE_MAX_BYTES),
            |bytes| {
                parse_key_file(bytes).ok().map(|parsed| KeyStructural {
                    database_id: parsed.database_id,
                    key_slot_id: parsed.key_slot_id,
                })
            },
        );
        let recovery_structure = parse_structural(
            self.structural_bytes(&recovery_file, recovery, RECOVERY_KIT_MAX_BYTES),
            |bytes| {
                parse_recovery_kit_metadata(bytes)
                    .ok()
                    .map(|parsed| RecoveryStructural {
                        database_id: parsed.database_id,
                        recovery_slot_id: parsed.recovery_slot_id,
                    })
            },
        );
        let anchor_structure = parse_structural(
            self.structural_bytes(&anchor_path, anchor, REVISION_ANCHOR_MAX_BYTES),
            parse_anchor_structural,
        );
        let recovery_anchor_structure = parse_structural(
            self.structural_bytes(
                &recovery_anchor_path,
                recovery_anchor,
                REVISION_ANCHOR_MAX_BYTES,
            ),
            parse_anchor_structural,
        );

        let mut database_candidates = Vec::<String>::new();
        let mut add_candidate = |candidate: Option<&String>| {
            if let Some(candidate) = candidate
                && !candidate.is_empty()
                && !database_candidates.contains(candidate)
            {
                database_candidates.push(candidate.clone());
            }
        };
        // Only the protected owner key and the registered profile are allowed
        // to establish the server identity. Anchors and recovery metadata are
        // consistency evidence, but trusting them to choose the lookup target
        // would let a copied or misplaced artifact redirect server inspection.
        add_candidate(profile.and_then(|entry| entry.database_id.as_ref()));
        add_candidate(key_structure.parsed().map(|parsed| &parsed.database_id));

        let (
            data,
            data_path,
            lock_path,
            datastore_kind,
            mongo_server_inspection,
            container_structure,
        ) = match &storage {
            StorageSelection::File { data_file } => {
                let data = inspect(data_file);
                let container_structure = parse_structural(
                    self.structural_bytes(data_file, data, CONTAINER_MAX_BYTES),
                    parse_container_structural,
                );
                (
                    data,
                    Some(data_file.clone()),
                    Some(lock_path_for(data_file)),
                    "local-file",
                    MongoServerInspection::with_state(MongoServerState::NotApplicable),
                    container_structure,
                )
            }
            StorageSelection::MongoDb { .. } => {
                let (data, data_path, container_structure, server_inspection) = self
                    .inspect_mongodb_server_structure(
                        &storage,
                        &database_candidates,
                        query.mongo_uri.as_ref(),
                    );
                (
                    data,
                    data_path,
                    None,
                    "mongodb",
                    server_inspection,
                    container_structure,
                )
            }
        };
        let lock = lock_path.as_deref().map_or(PathOccupant::Vacant, inspect);

        let evidence = StructuralEvidence {
            container: &container_structure,
            key: &key_structure,
            recovery: &recovery_structure,
            anchor: &anchor_structure,
            recovery_anchor: &recovery_anchor_structure,
            profile_database_id: profile.and_then(|entry| entry.database_id.as_deref()),
        };
        let server_data_inconsistent = matches!(
            mongo_server_inspection.state,
            MongoServerState::Malformed
                | MongoServerState::Mismatched
                | MongoServerState::MultipleOrAmbiguous
        );
        let data_consistency = if server_data_inconsistent {
            ArtifactConsistency::Inconsistent
        } else {
            data_consistency(&evidence)
        };
        let key_consistency = key_consistency(&evidence);
        let recovery_consistency = recovery_consistency(&evidence);
        let anchor_consistency = anchor_structure_consistency(&anchor_structure, &evidence);
        let recovery_anchor_consistency =
            anchor_structure_consistency(&recovery_anchor_structure, &evidence);

        let server_state_unknown = mongo_server_inspection.unknown_state();
        let data_present = !server_state_unknown && !data.is_vacant();
        let present_entries = [
            (data_present, data_consistency),
            (!key.is_vacant(), key_consistency),
            (!recovery.is_vacant(), recovery_consistency),
            (!anchor.is_vacant(), anchor_consistency),
            (!recovery_anchor.is_vacant(), recovery_anchor_consistency),
        ];
        let present_artifacts = present_entries
            .iter()
            .filter(|(present, _)| *present)
            .count();
        let any_inconsistent = present_entries.iter().any(|(present, consistency)| {
            *present && *consistency == ArtifactConsistency::Inconsistent
        });
        let any_unknown = present_entries
            .iter()
            .any(|(present, consistency)| *present && *consistency == ArtifactConsistency::Unknown);
        let final_datastore_revision_proven = datastore_kind != "mongodb"
            || mongo_server_inspection.state == MongoServerState::RevisionTwo;
        let all_present_consistent = present_artifacts == 5
            && final_datastore_revision_proven
            && present_entries.iter().all(|(present, consistency)| {
                !*present || *consistency == ArtifactConsistency::Consistent
            });
        let assessment = if present_artifacts == 0
            && !profile_registered
            && lock.is_vacant()
            && server_state_unknown
        {
            "ambiguous-mongodb-server-unverified"
        } else if present_artifacts == 0 && !profile_registered && lock.is_vacant() {
            "clean"
        } else if present_artifacts == 0 && !profile_registered {
            "stale-lock-manual-inspection"
        } else if any_inconsistent {
            "partial-artifacts-inconsistent"
        } else if server_state_unknown {
            "ambiguous-mongodb-server-unverified"
        } else if profile_registered && all_present_consistent {
            "complete-no-incomplete-evidence"
        } else if profile_registered && present_artifacts == 0 {
            "profile-registered-no-artifacts"
        } else if profile_registered {
            "partial-artifacts-profile-registered"
        } else if any_unknown {
            "partial-artifacts-retained-unverified"
        } else {
            "partial-artifacts-coherent-retained"
        };
        Ok(IncompleteInspection {
            data_file: data,
            key_file: key,
            recovery_file: recovery,
            anchor_file: anchor,
            recovery_anchor_file: recovery_anchor,
            lock_file: lock,
            data_file_path: data_path,
            key_file_path: key_file,
            recovery_file_path: recovery_file,
            anchor_file_path: anchor_path,
            recovery_anchor_file_path: recovery_anchor_path,
            lock_file_path: lock_path,
            data_consistency,
            key_consistency,
            recovery_consistency,
            anchor_consistency,
            recovery_anchor_consistency,
            profile_registered,
            datastore_kind,
            mongo_server_inspection,
            assessment,
        })
    }

    /// Full first-installation initialization. Ordered exactly as the contract
    /// requires: validate, lock, keys, owner key file, database, vault,
    /// recovery, read-back verification, registry publication, profile
    /// selection. It refuses to proceed when any profile is already registered.
    pub fn onboarding_initialize(
        &self,
        request: &InitializationRequest,
        cancellation: &dyn CancellationToken,
        progress: Option<&mut ProgressSink>,
    ) -> Result<InitializationReceipt, OnboardingError> {
        self.onboarding_initialize_inner(request, cancellation, progress, false)
    }

    /// Initializes one additional database/profile while preserving existing
    /// registry entries. This is the profile-management reuse entry point; it
    /// remains a complete onboarding initialization rather than a reduced or
    /// bypassed variant.
    pub fn onboarding_initialize_additional_profile(
        &self,
        request: &InitializationRequest,
        cancellation: &dyn CancellationToken,
        progress: Option<&mut ProgressSink>,
    ) -> Result<InitializationReceipt, OnboardingError> {
        self.onboarding_initialize_inner(request, cancellation, progress, true)
    }

    #[allow(clippy::too_many_lines)]
    fn onboarding_initialize_inner(
        &self,
        request: &InitializationRequest,
        cancellation: &dyn CancellationToken,
        progress: Option<&mut ProgressSink>,
        additional_profile: bool,
    ) -> Result<InitializationReceipt, OnboardingError> {
        let mut sequence = 0u32;
        let mut emit = |stage: &'static str, progress: &mut Option<&mut ProgressSink>| {
            sequence += 1;
            if let Some(sink) = progress.as_deref_mut() {
                sink(ProgressEvent {
                    stage,
                    sequence,
                    total: u32::try_from(PROGRESS_STAGES.len()).unwrap_or(u32::MAX),
                });
            }
        };
        let mut progress = progress;

        // Stage 1: validation.
        emit(PROGRESS_STAGES[0], &mut progress);
        self.validate_request(request)?;
        if cancellation.cancelled() {
            return Err(onb_error(
                FailureCategory::Cancelled,
                "initialization cancelled before artifact creation",
            ));
        }

        // Stage 2: prepare protected storage + acquire cross-interface initialization lock.
        emit(PROGRESS_STAGES[1], &mut progress);
        let registry_path = self.registry_path(request.config_dir.as_deref())?;
        if let Some(parent) = registry_path.as_path().parent()
            && let Ok(directory) = ProtectedPathBuf::new(parent)
        {
            self.fs
                .ensure_owner_only_directory(&directory)
                .map_err(|_| {
                    onb_error(
                        FailureCategory::UnsafeDestination,
                        "configuration directory is unsafe",
                    )
                })?;
        }
        let canonical_registry_path = self
            .fs
            .canonicalize_operational(registry_path.as_path())
            .map_err(|_| validation("registry path is invalid"))?;
        let global_lock_path = self.protected(&format!(
            "{}.initialization.lock",
            canonical_registry_path.display()
        ))?;
        let global_lock_metadata = format!(
            "{{\"ownerPid\":{},\"purpose\":\"onboarding-initialization\"}}\n",
            std::process::id()
        );
        let _global_initialization_lock = self
            .locking
            .try_acquire(&global_lock_path, global_lock_metadata.as_bytes())
            .map_err(|_| {
                onb_error(
                    FailureCategory::Conflict,
                    "another initialization is already in progress",
                )
            })?;
        // Existing-installation and profile-conflict checks happen inside the
        // cross-interface lock and before any artifact creation. Onboarding is
        // initial setup, not a profile-management mutation operation.
        let initial_registry = self.read_registry(&registry_path)?;
        let requested_profile_id = request
            .profile_id
            .clone()
            .unwrap_or_else(|| "default".into());
        if initial_registry
            .profiles
            .iter()
            .any(|profile| profile.id == requested_profile_id)
        {
            return Err(onb_error(
                FailureCategory::ExistingInstallation,
                "profile id is already registered",
            ));
        }
        if !additional_profile && !initial_registry.profiles.is_empty() {
            return Err(onb_error(
                FailureCategory::ExistingInstallation,
                "Kavrix is already configured; initialization will not overwrite it",
            ));
        }
        let data_file = match &request.storage {
            StorageSelection::File { data_file } => data_file.clone(),
            StorageSelection::MongoDb { .. } => String::new(),
        };
        let mut created_paths: Vec<ProtectedPathBuf> = Vec::new();
        let cleanup_created = |fs: &dyn ProtectedFileSystemPort, paths: &[ProtectedPathBuf]| {
            for path in paths {
                let _ = fs.delete_regular_file(path);
            }
        };
        let mut datastore_mutation_started = false;
        macro_rules! cancel_checkpoint {
            () => {{
                if cancellation.cancelled() {
                    if datastore_mutation_started {
                        // After datastore mutation there is no reliable local
                        // rollback boundary. Retain the owner key, recovery
                        // material, anchors, and datastore together so the user
                        // does not lose the only material capable of opening
                        // the partially initialized encrypted database.
                        return Err(onb_error(
                            FailureCategory::Incomplete,
                            "initialization cancelled after datastore mutation; protected artifacts were retained together and must be inspected before retrying",
                        ));
                    }
                    cleanup_created(self.fs, &created_paths);
                    return Err(onb_error(
                        FailureCategory::Cancelled,
                        "initialization cancelled before datastore mutation; initialization-created files were removed",
                    ));
                }
            }};
        }
        let key_path = self.protected(&request.key_file)?;
        let recovery_path = self.protected(&request.recovery_file)?;
        let anchor_path = self.protected(&anchor_path_for(&request.key_file))?;
        let recovery_anchor_path =
            self.protected(&recovery_anchor_path_for(&request.recovery_file))?;
        for artifact_path in [
            &key_path,
            &recovery_path,
            &anchor_path,
            &recovery_anchor_path,
        ] {
            if let Some(parent) = artifact_path.as_path().parent()
                && !parent.as_os_str().is_empty()
                && let Ok(directory) = ProtectedPathBuf::new(parent)
            {
                self.fs
                    .ensure_owner_only_directory(&directory)
                    .map_err(|_| {
                        onb_error(
                            FailureCategory::UnsafeDestination,
                            "artifact directory is unsafe",
                        )
                    })?;
            }
        }
        for (path, name) in [
            (&key_path, "key file"),
            (&recovery_path, "recovery file"),
            (&anchor_path, "anchor file"),
            (&recovery_anchor_path, "recovery anchor file"),
        ] {
            self.fs.validate_new_file_destination(path).map_err(|e| {
                onb_error(
                    FailureCategory::UnsafeDestination,
                    format!("{name}: {}", e.message()),
                )
            })?;
            if !self
                .fs
                .inspect_path(path)
                .map_err(|_| onb_error(FailureCategory::Storage, "destination inspection failed"))?
                .is_vacant()
            {
                return Err(onb_error(
                    FailureCategory::ExistingInstallation,
                    format!("{name} already exists"),
                ));
            }
        }
        let data_path = if data_file.is_empty() {
            None
        } else {
            let path = self.protected(&data_file)?;
            if let Some(parent) = path.as_path().parent()
                && !parent.as_os_str().is_empty()
                && let Ok(directory) = ProtectedPathBuf::new(parent)
            {
                self.fs
                    .ensure_owner_only_directory(&directory)
                    .map_err(|_| {
                        onb_error(
                            FailureCategory::UnsafeDestination,
                            "storage directory is unsafe",
                        )
                    })?;
            }
            self.fs.validate_new_file_destination(&path).map_err(|e| {
                onb_error(FailureCategory::UnsafeDestination, e.message().to_string())
            })?;
            if !self
                .fs
                .inspect_path(&path)
                .map_err(|_| onb_error(FailureCategory::Storage, "destination inspection failed"))?
                .is_vacant()
            {
                return Err(onb_error(
                    FailureCategory::ExistingInstallation,
                    "data file already exists",
                ));
            }
            Some(path)
        };
        let lock_guard = if let Some(data_path) = &data_path {
            let lock_path = self.protected(&lock_path_for(&data_file))?;
            let metadata = format!(
                "{{\"ownerPid\":{},\"purpose\":\"database-file\"}}\n",
                std::process::id()
            );
            let guard = self
                .locking
                .try_acquire(&lock_path, metadata.as_bytes())
                .map_err(|_| {
                    onb_error(
                        FailureCategory::Conflict,
                        "storage initialization is locked",
                    )
                })?;
            let _ = data_path;
            Some(guard)
        } else {
            None
        };

        // Stage 2 (continued): prepare the storage backend and prove
        // pre-mutation viability before any artifact creation. For MongoDB,
        // connectivity, transaction capability, and collection occupancy are
        // established here — inside the initialization lock but ahead of the
        // mutation window — so rejection never depends on artifact cleanup and
        // never leaves initialization debris behind. The occupancy scan is
        // best-effort operator-facing evidence; mutation-time conflict
        // detection remains the authoritative occupancy guard. A scan failure
        // fails closed because initialization must not mutate collections
        // whose contents could not be established.
        let mut store: Box<dyn DatabaseStorePort + '_> = match &request.storage {
            StorageSelection::File { .. } => {
                let path = data_path.clone().ok_or_else(|| {
                    onb_error(
                        FailureCategory::Internal,
                        "data file path missing for file storage",
                    )
                })?;
                self.stores.file_store(self.fs, path)
            }
            StorageSelection::MongoDb {
                database,
                database_collection,
                vault_collection,
                allow_insecure_transport,
            } => {
                let uri = request
                    .mongo_uri
                    .as_ref()
                    .ok_or_else(|| validation("mongodb storage requires a connection URI"))?;
                let probe = self
                    .stores
                    .probe_mongo(uri.expose_secret(), *allow_insecure_transport);
                if !probe.ok {
                    return Err(onb_error(FailureCategory::Connection, probe.detail));
                }
                if !probe.transaction_capable {
                    return Err(onb_error(
                        FailureCategory::UnsupportedStorage,
                        "MongoDB deployment does not support required multi-document transactions",
                    ));
                }
                let mut store = self
                    .stores
                    .mongo_store(
                        uri.expose_secret(),
                        database,
                        database_collection,
                        vault_collection,
                        *allow_insecure_transport,
                    )
                    .map_err(map_store_error)?;
                let occupancy = store.inspect_contents().map_err(map_store_error)?;
                if occupancy.has_observed_records() {
                    return Err(onb_error(
                        FailureCategory::ExistingInstallation,
                        "MongoDB database or vault collections already contain initialization records",
                    ));
                }
                store
            }
        };
        cancel_checkpoint!();

        // Stage 3+4: generate keys and build the encrypted document set.
        emit(PROGRESS_STAGES[2], &mut progress);
        let artifacts = build_initialization(
            self.crypto,
            self.clock,
            request.vault_name.trim(),
            request.vault_name.trim(),
        )
        .map_err(|_| {
            onb_error(
                FailureCategory::Internal,
                "key generation or encryption failed",
            )
        })?;
        cancel_checkpoint!();

        // Owner key file creation happens before datastore publication.
        emit(PROGRESS_STAGES[3], &mut progress);
        let key_bytes = serialize_key_file(
            self.crypto,
            artifacts.portable_key.expose_secret(),
            &artifacts.database_id,
            &artifacts.key_slot_id,
            request.master_passphrase.expose_secret().as_bytes(),
        )
        .map_err(|_| onb_error(FailureCategory::Internal, "key file serialization failed"))?;
        self.fs
            .create_owner_only_file(&key_path, &key_bytes)
            .map_err(|e| match e.kind() {
                ProtectionErrorKind::Exists => onb_error(
                    FailureCategory::ExistingInstallation,
                    "key file already exists",
                ),
                _ => onb_error(FailureCategory::Storage, "key file creation failed"),
            })?;
        created_paths.push(key_path.clone());
        cancel_checkpoint!();

        // Storage: create database at revision 0, then vault transactionally.
        // The datastore itself is never registered for automatic cleanup:
        // once any record or container mutation may have occurred, the owner
        // key, anchors, and datastore are retained together for non-destructive
        // inspection rather than risking deletion of user data.
        //
        // The datastore mutation window opens at the first mutating storage
        // operation below. Every failure or cancellation from this point is
        // post-mutation: even when the first operation itself reports failure,
        // the outcome cannot always be proven negative (server-side application
        // and post-commit publication validation are not atomic with their
        // error responses), so protected artifacts are retained together for
        // inspection. All storage preparation — connectivity probing,
        // transaction capability, and occupancy scanning — was completed in
        // the preparation stage above, so no failure inside this closure is
        // pre-mutation.
        datastore_mutation_started = true;
        let result = (|| -> Result<(), OnboardingError> {
            emit(PROGRESS_STAGES[4], &mut progress);
            store
                .create_database(&artifacts.database_revision_zero)
                .map_err(map_store_error)?;
            self.fs
                .create_owner_only_file(&anchor_path, artifacts.anchor_revision_zero.as_bytes())
                .map_err(|_| {
                    onb_error(FailureCategory::Storage, "revision anchor creation failed")
                })?;
            created_paths.push(anchor_path.clone());
            emit(PROGRESS_STAGES[5], &mut progress);
            store
                .create_vault_transactional(
                    &artifacts.database_revision_one,
                    0,
                    &artifacts.vault_document,
                )
                .map_err(map_store_error)?;
            self.fs
                .replace_owner_only_file(&anchor_path, artifacts.anchor_revision_one.as_bytes())
                .map_err(|_| {
                    onb_error(
                        FailureCategory::Storage,
                        "revision anchor advancement failed",
                    )
                })?;
            store
                .update_database(&artifacts.database_revision_two, 1)
                .map_err(map_store_error)?;
            self.fs
                .replace_owner_only_file(&anchor_path, artifacts.anchor_after_creation.as_bytes())
                .map_err(|_| {
                    onb_error(
                        FailureCategory::Storage,
                        "revision anchor advancement failed",
                    )
                })?;
            // Read-back verification of what was actually persisted.
            let readback = store
                .read_database(&artifacts.database_id)
                .map_err(map_store_error)?
                .ok_or_else(|| onb_error(FailureCategory::Storage, "database read-back missing"))?;
            let vaults = store
                .list_vaults(&artifacts.database_id)
                .map_err(map_store_error)?;
            let vault = vaults
                .iter()
                .find(|vault| vault.id == artifacts.vault_id)
                .ok_or_else(|| onb_error(FailureCategory::Storage, "vault read-back missing"))?;
            if readback != artifacts.database_revision_two || *vault != artifacts.vault_document {
                return Err(onb_error(
                    FailureCategory::Storage,
                    "read-back content differs",
                ));
            }
            Ok(())
        })();
        if let Err(error) = result {
            return Err(post_mutation_failure(&error));
        }
        cancel_checkpoint!();

        // Stage 7: recovery kit.
        emit(PROGRESS_STAGES[6], &mut progress);
        let kit_bytes = post_mutation_result(
            serialize_recovery_kit(
                self.crypto,
                artifacts.recovery_key.expose_secret(),
                &artifacts.database_id,
                &artifacts.recovery_slot_id,
                request.recovery_passphrase.expose_secret().as_bytes(),
            )
            .map_err(|_| {
                onb_error(
                    FailureCategory::Internal,
                    "recovery kit serialization failed",
                )
            }),
        )?;
        post_mutation_result(
            self.fs
                .create_owner_only_file(&recovery_path, &kit_bytes)
                .map_err(|_| onb_error(FailureCategory::Storage, "recovery kit creation failed")),
        )?;
        created_paths.push(recovery_path.clone());
        // The owner anchor already tracks the final published datastore revision.
        // Create the recovery anchor once independently protected recovery
        // material exists.
        post_mutation_result(
            self.fs
                .create_owner_only_file(
                    &recovery_anchor_path,
                    artifacts.anchor_after_creation.as_bytes(),
                )
                .map_err(|_| {
                    onb_error(
                        FailureCategory::Storage,
                        "recovery revision anchor creation failed",
                    )
                }),
        )?;
        created_paths.push(recovery_anchor_path.clone());
        cancel_checkpoint!();

        // Stage 8: verify initialization (cryptographic authentication of the
        // artifacts as written, plus key file and recovery kit open).
        emit(PROGRESS_STAGES[7], &mut progress);
        let verification = (|| -> Result<(), OnboardingError> {
            let database_root = verify_readback(
                self.crypto,
                &artifacts.database_revision_two,
                &artifacts.vault_document,
                artifacts.portable_key.expose_secret(),
                artifacts.recovery_key.expose_secret(),
            )
            .map_err(|_| onb_error(FailureCategory::Internal, "artifact verification failed"))?;
            let anchor_read = self
                .fs
                .read_owner_only_file(
                    &anchor_path,
                    crate::modules::database::documents::REVISION_ANCHOR_MAX_BYTES,
                )
                .map_err(|_| {
                    onb_error(FailureCategory::Storage, "revision anchor read-back failed")
                })?;
            let (expected_anchor_metadata, _) =
                crate::modules::database::documents::revision_anchor_parse(
                    artifacts.anchor_after_creation.as_bytes(),
                )
                .ok_or_else(|| {
                    onb_error(FailureCategory::Internal, "generated anchor malformed")
                })?;
            verify_revision_anchor(
                self.crypto,
                &database_root,
                &anchor_read,
                &expected_anchor_metadata,
            )
            .map_err(|_| {
                onb_error(
                    FailureCategory::Authentication,
                    "revision anchor verification failed",
                )
            })?;
            let recovery_anchor_read = self
                .fs
                .read_owner_only_file(
                    &recovery_anchor_path,
                    crate::modules::database::documents::REVISION_ANCHOR_MAX_BYTES,
                )
                .map_err(|_| {
                    onb_error(
                        FailureCategory::Storage,
                        "recovery revision anchor read-back failed",
                    )
                })?;
            verify_revision_anchor(
                self.crypto,
                &database_root,
                &recovery_anchor_read,
                &expected_anchor_metadata,
            )
            .map_err(|_| {
                onb_error(
                    FailureCategory::Authentication,
                    "recovery revision anchor verification failed",
                )
            })?;
            let key_read = self
                .fs
                .read_owner_only_file(&key_path, KEYFILE_MAX_BYTES)
                .map_err(|_| onb_error(FailureCategory::Storage, "key file read-back failed"))?;
            let (portable, db_id, slot_id) = open_key_file(
                self.crypto,
                &key_read,
                request.master_passphrase.expose_secret().as_bytes(),
            )
            .map_err(|_| {
                onb_error(
                    FailureCategory::Authentication,
                    "key file verification failed",
                )
            })?;
            if db_id != artifacts.database_id
                || slot_id != artifacts.key_slot_id
                || portable.expose_secret() != artifacts.portable_key.expose_secret()
            {
                return Err(onb_error(
                    FailureCategory::Internal,
                    "key file binding mismatch",
                ));
            }
            let kit_read = self
                .fs
                .read_owner_only_file(
                    &recovery_path,
                    crate::modules::recovery::kit::RECOVERY_KIT_MAX_BYTES,
                )
                .map_err(|_| {
                    onb_error(FailureCategory::Storage, "recovery kit read-back failed")
                })?;
            let (recovery, rdb, rslot) = open_recovery_kit(
                self.crypto,
                &kit_read,
                request.recovery_passphrase.expose_secret().as_bytes(),
            )
            .map_err(|_| {
                onb_error(
                    FailureCategory::Authentication,
                    "recovery kit verification failed",
                )
            })?;
            if rdb != artifacts.database_id
                || rslot != artifacts.recovery_slot_id
                || recovery.expose_secret() != artifacts.recovery_key.expose_secret()
            {
                return Err(onb_error(
                    FailureCategory::Internal,
                    "recovery kit binding mismatch",
                ));
            }
            Ok(())
        })();
        if let Err(error) = verification {
            return Err(post_mutation_failure(&error));
        }
        cancel_checkpoint!();

        // Stage 9: publish the profile registry entry.
        emit(PROGRESS_STAGES[8], &mut progress);
        let registry_path = self.registry_path(request.config_dir.as_deref())?;
        if let Some(parent) = registry_path.as_path().parent()
            && let Ok(directory) = ProtectedPathBuf::new(parent)
        {
            self.fs
                .ensure_owner_only_directory(&directory)
                .map_err(|_| {
                    onb_error(
                        FailureCategory::UnsafeDestination,
                        "configuration directory is unsafe",
                    )
                })?;
        }
        let profile_id = request
            .profile_id
            .clone()
            .unwrap_or_else(|| "default".into());
        let registry_lock_path =
            self.protected(&format!("{}.lock", registry_path.as_path().display()))?;
        let registry_lock_metadata = format!(
            "{{\"ownerPid\":{},\"purpose\":\"profile-registry-onboarding\"}}\n",
            std::process::id()
        );
        let _registry_mutation_lock = self
            .locking
            .try_acquire(&registry_lock_path, registry_lock_metadata.as_bytes())
            .map_err(|_| {
                onb_error(
                    FailureCategory::Conflict,
                    "profile registry mutation is locked",
                )
            })?;
        let publication = (|| -> Result<(), OnboardingError> {
            let mut registry = self.read_registry(&registry_path)?;
            if registry
                .profiles
                .iter()
                .any(|profile| profile.id == profile_id)
            {
                return Err(onb_error(
                    FailureCategory::ExistingInstallation,
                    "profile registry changed during initialization; refusing to replace existing configuration",
                ));
            }
            if !additional_profile && !registry.profiles.is_empty() {
                return Err(onb_error(
                    FailureCategory::ExistingInstallation,
                    "profile registry changed during initialization; refusing to replace existing configuration",
                ));
            }
            let storage = match &request.storage {
                StorageSelection::File { data_file } => ProfileStorage::File {
                    data_file: data_file.clone(),
                },
                StorageSelection::MongoDb {
                    database,
                    database_collection,
                    vault_collection,
                    ..
                } => ProfileStorage::MongoDb {
                    database: database.clone(),
                    database_collection: database_collection.clone(),
                    vault_collection: vault_collection.clone(),
                },
            };
            registry.profiles.push(ProfileEntry {
                id: profile_id.clone(),
                key_file: request.key_file.clone(),
                storage,
                database_id: Some(artifacts.database_id.clone()),
                default_vault_id: Some(artifacts.vault_id.clone()),
            });
            registry.current = Some(profile_id.clone());
            let bytes = registry_to_bytes(&registry);
            match self.fs.inspect_path(&registry_path) {
                Ok(PathOccupant::Vacant) => self
                    .fs
                    .create_owner_only_file(&registry_path, &bytes)
                    .map_err(|_| {
                        onb_error(FailureCategory::Ambiguous, "registry publication conflict")
                    })?,
                Ok(PathOccupant::ProtectedFile { .. }) => self
                    .fs
                    .replace_owner_only_file(&registry_path, &bytes)
                    .map_err(|_| {
                        onb_error(FailureCategory::Ambiguous, "registry publication conflict")
                    })?,
                _ => {
                    return Err(onb_error(
                        FailureCategory::UnsafeDestination,
                        "profile registry path is unsafe",
                    ));
                }
            }
            Ok(())
        })();
        // Publication failure is post-mutation: the datastore is fully
        // initialized and every protected artifact exists, so the failure
        // must carry the same retained-state inspection guidance as every
        // other post-mutation failure rather than propagating bare.
        if let Err(error) = publication {
            return Err(post_mutation_failure(&error));
        }

        // Stage 10: completion. Publication is the point of no return: a
        // cancellation requested after it cannot safely misreport a completed
        // installation as cancelled, so the already-small completion stage is
        // allowed to finish truthfully. The lock guard drops here, releasing exactly
        // the acquired lock.
        emit(PROGRESS_STAGES[9], &mut progress);
        drop(lock_guard);
        Ok(InitializationReceipt {
            profile_id,
            database_id: artifacts.database_id,
            vault_id: artifacts.vault_id,
            key_slot_id: artifacts.key_slot_id,
            recovery_slot_id: artifacts.recovery_slot_id,
            recovery_ready: true,
            verification: InitializationVerification {
                datastore_readback: true,
                owner_key_opened: true,
                recovery_kit_opened: true,
                revision_anchors_verified: true,
            },
        })
    }
}

/// Minimum generated passphrase length. It stays well above the shortest
/// accepted master passphrase so the random part always dominates the entropy.
const GENERATED_PASSPHRASE_MIN_BYTES: usize = 24;
/// Maximum generated passphrase length accepted from an interface.
const GENERATED_PASSPHRASE_MAX_BYTES: usize = 128;
/// The memorable reference word is exactly this many bytes.
const REFERENCE_WORD_BYTES: usize = 8;
/// Rebuild attempts before a pathological repeated-run result is rejected.
const GENERATOR_ATTEMPTS: usize = 8;

const GENERATOR_LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const GENERATOR_UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const GENERATOR_DIGITS: &[u8] = b"23456789";
const GENERATOR_SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}:,.?/";
const GENERATOR_MIXED: &[u8] =
    b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*()-_=+[]{}:,.?/";

/// Longest run of one repeated byte.
fn generator_max_run(bytes: &[u8]) -> usize {
    let mut maximum = 1usize;
    let mut run = 1usize;
    for pair in bytes.windows(2) {
        if pair[0] == pair[1] {
            run += 1;
            maximum = maximum.max(run);
        } else {
            run = 1;
        }
    }
    maximum
}

fn validate_reference_word(reference: &str) -> Result<(), OnboardingError> {
    if reference.len() != REFERENCE_WORD_BYTES
        || !reference.bytes().all(|byte| byte.is_ascii_alphanumeric())
    {
        return Err(validation(
            "the reference word must be exactly 8 letters or digits",
        ));
    }
    if generator_max_run(reference.as_bytes()) >= 3 {
        return Err(validation(
            "the reference word must not repeat one character three or more times",
        ));
    }
    Ok(())
}

fn generator_random_byte() -> Result<u8, OnboardingError> {
    let mut buffer = [0u8; 1];
    getrandom::getrandom(&mut buffer).map_err(|_| {
        onb_error(
            FailureCategory::Internal,
            "the operating system random source is unavailable",
        )
    })?;
    Ok(buffer[0])
}

/// Uniform choice from a non-empty alphabet using rejection sampling.
fn generator_pick(alphabet: &[u8]) -> Result<u8, OnboardingError> {
    if alphabet.is_empty() || alphabet.len() > 256 {
        return Err(onb_error(
            FailureCategory::Internal,
            "invalid generator alphabet",
        ));
    }
    let limit = 256 - (256 % alphabet.len());
    loop {
        let value = usize::from(generator_random_byte()?);
        if value < limit {
            return Ok(alphabet[value % alphabet.len()]);
        }
    }
}

/// Uniform index below `bound` using rejection sampling.
fn generator_index(bound: usize) -> Result<usize, OnboardingError> {
    if bound == 0 || bound > 256 {
        return Err(onb_error(
            FailureCategory::Internal,
            "invalid generator bound",
        ));
    }
    let limit = 256 - (256 % bound);
    loop {
        let value = usize::from(generator_random_byte()?);
        if value < limit {
            return Ok(value % bound);
        }
    }
}

fn map_store_error(error: StoreError) -> OnboardingError {
    match error {
        StoreError::Conflict => onb_error(FailureCategory::Conflict, "storage conflict"),
        StoreError::Invalid => onb_error(FailureCategory::Storage, "stored content is invalid"),
        StoreError::Unsupported => onb_error(
            FailureCategory::UnsupportedStorage,
            "storage operation unsupported",
        ),
        StoreError::Connection => {
            onb_error(FailureCategory::Connection, "storage connection failed")
        }
        StoreError::Authentication => onb_error(
            FailureCategory::Authentication,
            "storage authentication failed",
        ),
        StoreError::Ambiguous => onb_error(
            FailureCategory::Ambiguous,
            "storage operation outcome is uncertain; inspect existing state before retrying",
        ),
        StoreError::Operation => onb_error(FailureCategory::Storage, "storage operation failed"),
    }
}

fn default_data_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("Kavrix");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA")
            && !appdata.is_empty()
        {
            return PathBuf::from(appdata).join("Kavrix");
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("kavrix");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.is_empty()
        {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("kavrix");
        }
    }
    PathBuf::from(".kavrix-data")
}

fn default_config_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("kavrix");
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home).join(".config").join("kavrix");
    }
    PathBuf::from(".kavrix-config")
}

#[cfg(test)]
mod generator_tests {
    use super::OnboardingEngine;

    fn generated(reference: &str, length: usize) -> String {
        OnboardingEngine::generate_passphrase(reference, length)
            .expect("generator succeeds")
            .expose_secret()
            .to_owned()
    }

    #[test]
    fn generated_passphrases_embed_the_reference_and_every_character_class() {
        let reference = "Harbor42";
        let passphrase = generated(reference, 32);
        assert_eq!(passphrase.len(), 32);
        assert!(passphrase.contains(reference));
        assert!(
            passphrase
                .chars()
                .any(|character| character.is_ascii_lowercase())
        );
        assert!(
            passphrase
                .chars()
                .any(|character| character.is_ascii_uppercase())
        );
        assert!(
            passphrase
                .chars()
                .any(|character| character.is_ascii_digit())
        );
        assert!(
            passphrase
                .chars()
                .any(|character| !character.is_ascii_alphanumeric())
        );
        assert!(!passphrase.chars().any(char::is_whitespace));
    }

    #[test]
    fn generated_passphrases_differ_between_calls() {
        assert_ne!(generated("Harbor42", 24), generated("Harbor42", 24));
    }

    #[test]
    fn generated_passphrases_reject_invalid_inputs() {
        assert!(OnboardingEngine::generate_passphrase("short", 24).is_err());
        assert!(OnboardingEngine::generate_passphrase("Harbor4!", 24).is_err());
        assert!(OnboardingEngine::generate_passphrase("Harbor42", 8).is_err());
        assert!(OnboardingEngine::generate_passphrase("aaaabbbb", 24).is_err());
    }
}
