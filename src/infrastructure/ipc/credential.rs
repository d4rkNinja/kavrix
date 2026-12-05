//! Thin Tauri adapters for the shared credential service.
//!
//! Every command validates a bounded transport shape, delegates to the shared
//! synchronous `CredentialService` on a blocking worker, and maps typed
//! `CredentialError` values onto the stable IPC error categories. Secret
//! material only enters requests through `SecretString` fields and only
//! `credential_reveal_field` may return plaintext, behind `confirmed: true`.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::State;

use crate::modules::credential::domain::{
    CredentialError, CredentialField, CredentialFieldType, CredentialSort, CredentialSummary,
    EnvironmentMapEntryInput, EnvironmentMapValueInput, FieldValueInput, FieldValueState,
    MaskedUpdate, SortDirection, TagMatch, ValidationConstraints,
};
use crate::modules::credential::service::{
    AccessStatus, AddFieldRequest, CopyFieldRequest, CreateCredentialRequest, CredentialListPage,
    CredentialMutationReceipt, CredentialReference, CredentialService, CredentialTemplateDetail,
    CredentialTemplateMetadata, CredentialValidationIssue, CustomFieldInput,
    DuplicateCredentialRequest, FieldValueUpdate, ListCredentialsRequest, RemoveCredentialRequest,
    RemoveFieldRequest, RenameCredentialRequest, ReorderFieldsRequest, RevealFieldRequest,
    RevealedFieldValue, TemplateDraftRequest, TemplateValueInput, UpdateCredentialRequest,
    UpdateCustomFieldLabelRequest, UpdateFieldRequest, VaultSummary,
};
use crate::security::secrets::SecretString;

use super::tauri::{
    IpcError, deserialize_optional_secret_string, deserialize_secret_string, internal,
    ipc_error_named,
};

const MAX_TEXT_BYTES: usize = 1_048_576;
const MAX_LIST_ELEMENTS: usize = 1_000;

pub struct DesktopCredentialState {
    pub(crate) service: Arc<CredentialService>,
}

impl DesktopCredentialState {
    #[must_use]
    pub(crate) fn new(service: Arc<CredentialService>) -> Self {
        Self { service }
    }
}

pub(crate) fn credential_error(error: CredentialError) -> IpcError {
    match error {
        CredentialError::Validation(message) => ipc_error_named("validation", message),
        CredentialError::Authentication => {
            ipc_error_named("authentication", "credential unlock authentication failed")
        }
        CredentialError::Locked => ipc_error_named(
            "authentication",
            "credential access is locked; unlock the vault first",
        ),
        CredentialError::NotFound => ipc_error_named("not-found", "credential object not found"),
        CredentialError::AuthorizationDenied => {
            ipc_error_named("authorization-denied", "credential authorization denied")
        }
        CredentialError::CrossVault => ipc_error_named(
            "authorization-denied",
            "the credential is outside the selected vault boundary",
        ),
        CredentialError::ConfirmationRequired => {
            ipc_error_named("confirmation-required", "explicit confirmation is required")
        }
        CredentialError::Ambiguous => {
            ipc_error_named("ambiguous", "credential reference is ambiguous")
        }
        CredentialError::Conflict | CredentialError::DuplicateName => {
            ipc_error_named("conflict", "credential revision or name conflict")
        }
        CredentialError::DuplicateFieldKey => {
            ipc_error_named("conflict", "field key is duplicated within the credential")
        }
        CredentialError::StorageAmbiguous => ipc_error_named(
            "storage",
            "credential storage state or mutation outcome is ambiguous; reconcile before retrying",
        ),
        CredentialError::Storage => ipc_error_named("storage", "credential storage failed"),
        CredentialError::Malformed | CredentialError::Crypto => {
            internal("credential payload or cryptography failed")
        }
        CredentialError::Unsupported => ipc_error_named(
            "unsupported",
            "operation is unsupported by the credential projection",
        ),
        CredentialError::UnsupportedTemplatePersistence => ipc_error_named(
            "unsupported",
            "user-defined reusable template persistence is not supported in this engine",
        ),
        CredentialError::Internal => internal("internal credential service error"),
    }
}

pub(crate) fn bounded(value: &str, max: usize, field: &str) -> Result<(), IpcError> {
    if value.len() > max {
        return Err(ipc_error_named(
            "validation",
            format!("{field} exceeds transport bounds"),
        ));
    }
    Ok(())
}

pub(crate) fn bounded_vec<T>(values: &[T], max: usize, field: &str) -> Result<(), IpcError> {
    if values.len() > max {
        return Err(ipc_error_named(
            "validation",
            format!("{field} exceeds transport bounds"),
        ));
    }
    Ok(())
}

pub(crate) fn bounded_optional(
    value: Option<&String>,
    max: usize,
    field: &str,
) -> Result<(), IpcError> {
    if let Some(value) = value {
        bounded(value, max, field)?;
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StructuredReference {
    context: String,
    service: String,
    item: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ReferenceTransport {
    id: Option<String>,
    name: Option<String>,
    structured: Option<StructuredReference>,
}

impl ReferenceTransport {
    pub(crate) fn into_reference(self) -> Result<CredentialReference, IpcError> {
        let supplied = usize::from(self.id.is_some())
            + usize::from(self.name.is_some())
            + usize::from(self.structured.is_some());
        if supplied != 1 {
            return Err(ipc_error_named(
                "validation",
                "credential reference must supply exactly one of id, name, or structured",
            ));
        }
        if let Some(id) = self.id {
            bounded(&id, 128, "credential id")?;
            return Ok(CredentialReference::Id(id));
        }
        if let Some(name) = self.name {
            bounded(&name, 256, "credential name")?;
            return Ok(CredentialReference::Name(name));
        }
        let structured = self.structured.ok_or_else(|| internal("reference"))?;
        bounded(&structured.context, 256, "structured context")?;
        bounded(&structured.service, 256, "structured service")?;
        bounded(&structured.item, 256, "structured item")?;
        Ok(CredentialReference::Structured {
            context: structured.context,
            service: structured.service,
            item: structured.item,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EnvironmentEntryTransport {
    key: String,
    #[serde(deserialize_with = "deserialize_secret_string")]
    value: SecretString,
    #[serde(default)]
    secret: bool,
}

impl EnvironmentEntryTransport {
    fn into_input(self) -> Result<EnvironmentMapEntryInput, IpcError> {
        bounded(&self.key, 256, "environment key")?;
        if self.key.is_empty() {
            return Err(ipc_error_named(
                "validation",
                "environment-map entry key must not be empty",
            ));
        }
        let value = if self.secret {
            EnvironmentMapValueInput::Secret(self.value)
        } else {
            EnvironmentMapValueInput::Text(self.value.expose_secret().to_owned())
        };
        Ok(EnvironmentMapEntryInput {
            key: self.key,
            value,
        })
    }
}

fn deserialize_secret_string_vec<'de, D>(deserializer: D) -> Result<Vec<SecretString>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::<String>::deserialize(deserializer)
        .map(|values| values.into_iter().map(SecretString::new).collect())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FieldValueTransport {
    kind: String,
    #[serde(default, deserialize_with = "deserialize_optional_secret_string")]
    value: Option<SecretString>,
    number: Option<f64>,
    flag: Option<bool>,
    #[serde(default, deserialize_with = "deserialize_secret_string_vec")]
    values: Vec<SecretString>,
    #[serde(default)]
    entries: Vec<EnvironmentEntryTransport>,
}

impl FieldValueTransport {
    fn into_input(self) -> Result<FieldValueInput, IpcError> {
        bounded_vec(&self.values, MAX_LIST_ELEMENTS, "field values")?;
        for value in &self.values {
            bounded(value.expose_secret(), MAX_TEXT_BYTES, "field value")?;
        }
        bounded_vec(&self.entries, MAX_LIST_ELEMENTS, "environment entries")?;
        match self.kind.as_str() {
            "text" => Ok(FieldValueInput::Text(
                self.value
                    .map(|value| value.expose_secret().to_owned())
                    .ok_or_else(|| ipc_error_named("validation", "text field value is missing"))?,
            )),
            "secret" => Ok(FieldValueInput::Secret(self.value.ok_or_else(|| {
                ipc_error_named("validation", "secret field value is missing")
            })?)),
            "number" => {
                let number = self
                    .number
                    .filter(|value| value.is_finite() && value.abs() <= 1e15)
                    .ok_or_else(|| {
                        ipc_error_named("validation", "number field value is missing or invalid")
                    })?;
                Ok(FieldValueInput::Number(number))
            }
            "boolean" => Ok(FieldValueInput::Boolean(self.flag.ok_or_else(|| {
                ipc_error_named("validation", "boolean field value is missing")
            })?)),
            "texts" => Ok(FieldValueInput::MultipleText(
                self.values
                    .iter()
                    .map(|value| value.expose_secret().to_owned())
                    .collect(),
            )),
            "secrets" => Ok(FieldValueInput::MultipleSecret(self.values)),
            "recoveryCodes" => Ok(FieldValueInput::RecoveryCodes(self.values)),
            "environmentMap" => Ok(FieldValueInput::EnvironmentMap(
                self.entries
                    .into_iter()
                    .map(EnvironmentEntryTransport::into_input)
                    .collect::<Result<Vec<_>, _>>()?,
            )),
            _ => Err(ipc_error_named(
                "validation",
                "field value kind is unsupported",
            )),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
#[derive(Default)]
enum MaskedStringTransport {
    #[default]
    Keep,
    Clear,
    Replace {
        value: String,
    },
}

impl From<MaskedStringTransport> for MaskedUpdate<String> {
    fn from(value: MaskedStringTransport) -> Self {
        match value {
            MaskedStringTransport::Keep => Self::Keep,
            MaskedStringTransport::Clear => Self::Clear,
            MaskedStringTransport::Replace { value } => Self::Replace(value),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
#[derive(Default)]
enum MaskedTagsTransport {
    #[default]
    Keep,
    Clear,
    Replace {
        value: Vec<String>,
    },
}

impl From<MaskedTagsTransport> for MaskedUpdate<Vec<String>> {
    fn from(value: MaskedTagsTransport) -> Self {
        match value {
            MaskedTagsTransport::Keep => Self::Keep,
            MaskedTagsTransport::Clear => Self::Clear,
            MaskedTagsTransport::Replace { value } => Self::Replace(value),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
#[derive(Default)]
enum MaskedU32Transport {
    #[default]
    Keep,
    Clear,
    Replace {
        value: u32,
    },
}

impl From<MaskedU32Transport> for MaskedUpdate<u32> {
    fn from(value: MaskedU32Transport) -> Self {
        match value {
            MaskedU32Transport::Keep => Self::Keep,
            MaskedU32Transport::Clear => Self::Clear,
            MaskedU32Transport::Replace { value } => Self::Replace(value),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum MaskedFieldValueTransport {
    Keep,
    Clear,
    Replace { value: FieldValueTransport },
}

impl MaskedFieldValueTransport {
    fn into_update(self) -> Result<MaskedUpdate<FieldValueInput>, IpcError> {
        Ok(match self {
            Self::Keep => MaskedUpdate::Keep,
            Self::Clear => MaskedUpdate::Clear,
            Self::Replace { value } => MaskedUpdate::Replace(value.into_input()?),
        })
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ValidationConstraintsTransport {
    min_length: Option<u64>,
    max_length: Option<u64>,
    pattern: Option<String>,
    minimum: Option<f64>,
    maximum: Option<f64>,
    #[serde(default)]
    allowed_schemes: Vec<String>,
}

impl From<ValidationConstraintsTransport> for ValidationConstraints {
    fn from(value: ValidationConstraintsTransport) -> Self {
        Self {
            min_length: value.min_length,
            max_length: value.max_length,
            pattern: value.pattern,
            minimum: value.minimum,
            maximum: value.maximum,
            allowed_schemes: value.allowed_schemes,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CustomFieldTransport {
    key: String,
    label: String,
    description: Option<String>,
    field_type: String,
    required: bool,
    repeatable: bool,
    sensitive: Option<bool>,
    #[serde(default)]
    validation: ValidationConstraintsTransport,
    value: Option<FieldValueTransport>,
}

impl CustomFieldTransport {
    fn into_input(self) -> Result<CustomFieldInput, IpcError> {
        let field_type = CredentialFieldType::from_legacy_wire_name(&self.field_type)
            .ok_or_else(|| ipc_error_named("validation", "custom field type is unsupported"))?;
        bounded(&self.key, 128, "field key")?;
        bounded(&self.label, 256, "field label")?;
        if let Some(description) = &self.description {
            bounded(description, 512, "field description")?;
        }
        Ok(CustomFieldInput {
            key: self.key,
            label: self.label,
            description: self.description,
            field_type,
            required: self.required,
            repeatable: self.repeatable,
            sensitive: self.sensitive,
            validation: self.validation.into(),
            value: match self.value {
                Some(value) => Some(value.into_input()?),
                None => None,
            },
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TemplateValueTransport {
    key: String,
    value: FieldValueTransport,
}

impl TemplateValueTransport {
    fn into_input(self) -> Result<TemplateValueInput, IpcError> {
        bounded(&self.key, 128, "field key")?;
        Ok(TemplateValueInput {
            key: self.key,
            value: self.value.into_input()?,
        })
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct UnlockTransport {
    #[serde(deserialize_with = "deserialize_secret_string")]
    passphrase: SecretString,
    profile_id: Option<String>,
    vault_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_secret_string")]
    mongo_uri: Option<SecretString>,
    #[serde(default)]
    allow_insecure_transport: bool,
}

#[tauri::command]
pub(crate) async fn credential_unlock(
    state: State<'_, DesktopCredentialState>,
    request: UnlockTransport,
) -> Result<AccessStatusResponse, IpcError> {
    if let Some(profile) = &request.profile_id {
        bounded(profile, 128, "profile id")?;
    }
    if let Some(vault) = &request.vault_id {
        bounded(vault, 128, "vault id")?;
    }
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let status = service
            .unlock(&crate::modules::credential::service::UnlockRequest {
                passphrase: request.passphrase,
                profile_id: request.profile_id,
                config_dir: None,
                vault_id: request.vault_id,
                mongo_uri: request.mongo_uri,
                allow_insecure_transport: request.allow_insecure_transport,
            })
            .map_err(credential_error)?;
        Ok(AccessStatusResponse::from(&status))
    })
    .await
    .map_err(|_| internal("credential unlock task failed"))?
}

#[tauri::command]
pub(crate) async fn credential_lock(
    state: State<'_, DesktopCredentialState>,
) -> Result<(), IpcError> {
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || service.lock().map_err(credential_error))
        .await
        .map_err(|_| internal("credential lock task failed"))?
}

#[tauri::command]
pub(crate) async fn credential_status(
    state: State<'_, DesktopCredentialState>,
) -> Result<AccessStatusResponse, IpcError> {
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        service
            .status()
            .map(|status| AccessStatusResponse::from(&status))
            .map_err(credential_error)
    })
    .await
    .map_err(|_| internal("credential status task failed"))?
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AccessStatusResponse {
    locked: bool,
    profile_id: Option<String>,
    database_id: Option<String>,
    vault_id: Option<String>,
}

impl From<&AccessStatus> for AccessStatusResponse {
    fn from(status: &AccessStatus) -> Self {
        Self {
            locked: status.locked,
            profile_id: status.profile_id.clone(),
            database_id: status.database_id.clone(),
            vault_id: status.vault_id.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialSummaryResponse {
    id: String,
    vault_id: String,
    name: String,
    description: Option<String>,
    template_id: String,
    tags: Vec<String>,
    folder_id: Option<String>,
    tag_ids: Vec<String>,
    created_at: String,
    updated_at: String,
    revision: u64,
    deleted_at: Option<String>,
    expires_at: Option<String>,
}

impl From<&CredentialSummary> for CredentialSummaryResponse {
    fn from(summary: &CredentialSummary) -> Self {
        Self {
            id: summary.id.as_str().to_owned(),
            vault_id: summary.vault_id.as_str().to_owned(),
            name: summary.name.clone(),
            description: summary.description.clone(),
            template_id: summary.template_id.as_str().to_owned(),
            tags: summary.tags.clone(),
            folder_id: summary.folder_id.clone(),
            tag_ids: summary.tag_ids.clone(),
            created_at: summary.created_at.clone(),
            updated_at: summary.updated_at.clone(),
            revision: summary.revision,
            deleted_at: summary.deleted_at.clone(),
            expires_at: summary.expires_at.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind")]
pub(crate) enum FieldValueStateResponse {
    #[serde(rename = "missing")]
    Missing,
    #[serde(rename = "empty")]
    Empty,
    #[serde(rename = "present")]
    Present {
        redacted: bool,
        #[serde(rename = "elementCount")]
        element_count: usize,
    },
    #[serde(rename = "inapplicable")]
    Inapplicable,
    #[serde(rename = "unreadable")]
    Unreadable,
}

impl From<FieldValueState> for FieldValueStateResponse {
    fn from(state: FieldValueState) -> Self {
        match state {
            FieldValueState::Missing => Self::Missing,
            FieldValueState::Empty => Self::Empty,
            FieldValueState::Present {
                redacted,
                element_count,
            } => Self::Present {
                redacted,
                element_count,
            },
            FieldValueState::Inapplicable => Self::Inapplicable,
            FieldValueState::Unreadable => Self::Unreadable,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ValidationConstraintsResponse {
    min_length: Option<u64>,
    max_length: Option<u64>,
    pattern: Option<String>,
    minimum: Option<f64>,
    maximum: Option<f64>,
    allowed_schemes: Vec<String>,
}

impl From<&ValidationConstraints> for ValidationConstraintsResponse {
    fn from(validation: &ValidationConstraints) -> Self {
        Self {
            min_length: validation.min_length,
            max_length: validation.max_length,
            pattern: validation.pattern.clone(),
            minimum: validation.minimum,
            maximum: validation.maximum,
            allowed_schemes: validation.allowed_schemes.clone(),
        }
    }
}

// The wire contract intentionally exposes independent policy booleans; collapsing
// them into enums would change the desktop contract rather than improve it.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialFieldResponse {
    id: String,
    key: String,
    label: String,
    description: Option<String>,
    field_type: &'static str,
    origin: &'static str,
    required: bool,
    sensitive: bool,
    repeatable: bool,
    copyable: bool,
    searchable_locally: bool,
    show_in_preview: bool,
    copy_policy: &'static str,
    reveal_policy: &'static str,
    reauthentication_policy: &'static str,
    export_policy: &'static str,
    sort_order: u32,
    validation: ValidationConstraintsResponse,
    value_state: FieldValueStateResponse,
}

impl From<&CredentialField> for CredentialFieldResponse {
    fn from(field: &CredentialField) -> Self {
        Self {
            id: field.id.clone(),
            key: field.key.as_str().to_owned(),
            label: field.label.clone(),
            description: field.description.clone(),
            field_type: field.field_type.legacy_wire_name(),
            origin: match field.origin {
                crate::modules::credential::domain::FieldOrigin::Template => "template",
                crate::modules::credential::domain::FieldOrigin::Custom => "custom",
            },
            required: field.required,
            sensitive: field.sensitive,
            repeatable: field.repeatable,
            copyable: field.copyable,
            searchable_locally: field.searchable_locally,
            show_in_preview: field.show_in_preview,
            copy_policy: field.copy_policy.wire_name(),
            reveal_policy: field.reveal_policy.wire_name(),
            reauthentication_policy: field.reauthentication_policy.wire_name(),
            export_policy: field.export_policy.wire_name(),
            sort_order: field.sort_order,
            validation: ValidationConstraintsResponse::from(&field.validation),
            value_state: FieldValueStateResponse::from(field.value_state),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialDetailsResponse {
    id: String,
    vault_id: String,
    name: String,
    description: Option<String>,
    template_id: String,
    template_version: u32,
    fields: Vec<CredentialFieldResponse>,
    tags: Vec<String>,
    folder_id: Option<String>,
    tag_ids: Vec<String>,
    created_at: String,
    updated_at: String,
    expires_at: Option<String>,
    rotation_interval_days: Option<u32>,
    last_rotated_at: Option<String>,
    last_verified_at: Option<String>,
    revision: u64,
    deleted_at: Option<String>,
    favorite: bool,
    production_sensitive: bool,
}

impl From<&crate::modules::credential::domain::CredentialDetails> for CredentialDetailsResponse {
    fn from(details: &crate::modules::credential::domain::CredentialDetails) -> Self {
        Self {
            id: details.id.as_str().to_owned(),
            vault_id: details.vault_id.as_str().to_owned(),
            name: details.name.clone(),
            description: details.description.clone(),
            template_id: details.template_id.as_str().to_owned(),
            template_version: details.template_version,
            fields: details
                .fields
                .iter()
                .map(CredentialFieldResponse::from)
                .collect(),
            tags: details.tags.clone(),
            folder_id: details.folder_id.clone(),
            tag_ids: details.tag_ids.clone(),
            created_at: details.created_at.clone(),
            updated_at: details.updated_at.clone(),
            expires_at: details.expires_at.clone(),
            rotation_interval_days: details.rotation_interval_days,
            last_rotated_at: details.last_rotated_at.clone(),
            last_verified_at: details.last_verified_at.clone(),
            revision: details.revision,
            deleted_at: details.deleted_at.clone(),
            favorite: details.favorite,
            production_sensitive: details.production_sensitive,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialMutationReceiptResponse {
    credential_id: String,
    credential_revision: u64,
    vault_revision: u64,
}

impl From<&CredentialMutationReceipt> for CredentialMutationReceiptResponse {
    fn from(receipt: &CredentialMutationReceipt) -> Self {
        Self {
            credential_id: receipt.credential_id.clone(),
            credential_revision: receipt.credential_revision,
            vault_revision: receipt.vault_revision,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VaultSummaryResponse {
    id: String,
    database_id: String,
    created_at: String,
}

impl From<&VaultSummary> for VaultSummaryResponse {
    fn from(vault: &VaultSummary) -> Self {
        Self {
            id: vault.id.clone(),
            database_id: vault.database_id.clone(),
            created_at: vault.created_at.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct VaultListResponse {
    vaults: Vec<VaultSummaryResponse>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialListResponse {
    items: Vec<CredentialSummaryResponse>,
    total: usize,
    offset: usize,
    limit: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct DuplicateCheckResponse {
    matches: Vec<CredentialSummaryResponse>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialTemplateMetadataResponse {
    id: String,
    display_name: String,
    description: String,
    category: String,
    schema_version: u32,
    required_fields: Vec<String>,
    optional_fields: Vec<String>,
    custom_fields_allowed: bool,
}

impl From<&CredentialTemplateMetadata> for CredentialTemplateMetadataResponse {
    fn from(template: &CredentialTemplateMetadata) -> Self {
        Self {
            id: template.id.clone(),
            display_name: template.display_name.clone(),
            description: template.description.clone(),
            category: template.category.clone(),
            schema_version: template.schema_version,
            required_fields: template.required_fields.clone(),
            optional_fields: template.optional_fields.clone(),
            custom_fields_allowed: template.custom_fields_allowed,
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TemplateListResponse {
    templates: Vec<CredentialTemplateMetadataResponse>,
}

// Template field policy flags are independent wire-contract booleans.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialTemplateFieldDetailResponse {
    key: String,
    label: String,
    description: Option<String>,
    field_type: String,
    required: bool,
    sensitive: bool,
    repeatable: bool,
    copyable: bool,
    copy_policy: String,
    reveal_policy: String,
    sort_order: u32,
    validation: ValidationConstraintsResponse,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialTemplateDetailResponse {
    id: String,
    display_name: String,
    description: String,
    category: String,
    schema_version: u32,
    custom_fields_allowed: bool,
    fields: Vec<CredentialTemplateFieldDetailResponse>,
}

impl From<&CredentialTemplateDetail> for CredentialTemplateDetailResponse {
    fn from(detail: &CredentialTemplateDetail) -> Self {
        Self {
            id: detail.id.clone(),
            display_name: detail.display_name.clone(),
            description: detail.description.clone(),
            category: detail.category.clone(),
            schema_version: detail.schema_version,
            custom_fields_allowed: detail.custom_fields_allowed,
            fields: detail
                .fields
                .iter()
                .map(|field| CredentialTemplateFieldDetailResponse {
                    key: field.key.clone(),
                    label: field.label.clone(),
                    description: field.description.clone(),
                    field_type: field.field_type.clone(),
                    required: field.required,
                    sensitive: field.sensitive,
                    repeatable: field.repeatable,
                    copyable: field.copyable,
                    copy_policy: field.copy_policy.clone(),
                    reveal_policy: field.reveal_policy.clone(),
                    sort_order: field.sort_order,
                    validation: ValidationConstraintsResponse::from(&field.validation),
                })
                .collect(),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialValidationIssueResponse {
    field: String,
    code: &'static str,
    message: String,
}

impl From<&CredentialValidationIssue> for CredentialValidationIssueResponse {
    fn from(issue: &CredentialValidationIssue) -> Self {
        Self {
            field: issue.field.clone(),
            code: issue.code,
            message: issue.message.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TemplateValidationResponse {
    template_id: String,
    valid: bool,
    issues: Vec<CredentialValidationIssueResponse>,
}

#[derive(Serialize)]
#[serde(tag = "kind")]
pub(crate) enum RevealedEnvironmentValue {
    #[serde(rename = "text")]
    Text { value: String },
    #[serde(rename = "secret")]
    Secret { value: String },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RevealedEnvironmentEntryResponse {
    key: String,
    value: RevealedEnvironmentValue,
}

#[derive(Serialize)]
#[serde(tag = "kind")]
pub(crate) enum RevealedFieldResponse {
    #[serde(rename = "empty")]
    Empty,
    #[serde(rename = "text")]
    Text { value: String },
    #[serde(rename = "secret")]
    Secret { value: String },
    #[serde(rename = "number")]
    Number { value: f64 },
    #[serde(rename = "boolean")]
    Boolean { value: bool },
    #[serde(rename = "texts")]
    MultipleText { values: Vec<String> },
    #[serde(rename = "secrets")]
    MultipleSecret { values: Vec<String> },
    #[serde(rename = "recoveryCodes")]
    RecoveryCodes { values: Vec<String> },
    #[serde(rename = "environmentMap")]
    EnvironmentMap {
        entries: Vec<RevealedEnvironmentEntryResponse>,
    },
}

/*
 * These response types carry revealed plaintext across the IPC boundary.
 * Their Debug implementations are deliberately redacted so an accidental
 * debug print cannot disclose secret values.
 */
impl std::fmt::Debug for RevealedFieldResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self {
            Self::Empty => "empty",
            Self::Text { .. } => "text",
            Self::Secret { .. } => "secret",
            Self::Number { .. } => "number",
            Self::Boolean { .. } => "boolean",
            Self::MultipleText { .. } => "texts",
            Self::MultipleSecret { .. } => "secrets",
            Self::RecoveryCodes { .. } => "recoveryCodes",
            Self::EnvironmentMap { .. } => "environmentMap",
        };
        write!(formatter, "RevealedFieldResponse(REDACTED, kind={kind})")
    }
}

impl std::fmt::Debug for RevealedEnvironmentValue {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self {
            Self::Text { .. } => "text",
            Self::Secret { .. } => "secret",
        };
        write!(formatter, "RevealedEnvironmentValue(REDACTED, kind={kind})")
    }
}

impl std::fmt::Debug for RevealedEnvironmentEntryResponse {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "RevealedEnvironmentEntryResponse(REDACTED, key_len={})",
            self.key.len()
        )
    }
}

fn revealed_response(value: RevealedFieldValue) -> RevealedFieldResponse {
    match value {
        RevealedFieldValue::Empty => RevealedFieldResponse::Empty,
        RevealedFieldValue::Text(value) => RevealedFieldResponse::Text { value },
        RevealedFieldValue::Secret(secret) => RevealedFieldResponse::Secret {
            value: secret.expose_secret().to_owned(),
        },
        RevealedFieldValue::Number(value) => RevealedFieldResponse::Number { value },
        RevealedFieldValue::Boolean(value) => RevealedFieldResponse::Boolean { value },
        RevealedFieldValue::MultipleText(values) => RevealedFieldResponse::MultipleText { values },
        RevealedFieldValue::MultipleSecret(values) => RevealedFieldResponse::MultipleSecret {
            values: values
                .iter()
                .map(|secret| secret.expose_secret().to_owned())
                .collect(),
        },
        RevealedFieldValue::RecoveryCodes(values) => RevealedFieldResponse::RecoveryCodes {
            values: values
                .iter()
                .map(|secret| secret.expose_secret().to_owned())
                .collect(),
        },
        RevealedFieldValue::EnvironmentMap(entries) => RevealedFieldResponse::EnvironmentMap {
            entries: entries
                .into_iter()
                .map(|entry| {
                    let value = match entry.value {
                        EnvironmentMapValueInput::Text(value) => {
                            RevealedEnvironmentValue::Text { value }
                        }
                        EnvironmentMapValueInput::Secret(secret) => {
                            RevealedEnvironmentValue::Secret {
                                value: secret.expose_secret().to_owned(),
                            }
                        }
                    };
                    RevealedEnvironmentEntryResponse {
                        key: entry.key,
                        value,
                    }
                })
                .collect(),
        },
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ListTransport {
    query: Option<String>,
    template_id: Option<String>,
    vault_id: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    tag_match: Option<String>,
    #[serde(default)]
    without_tags: bool,
    folder: Option<String>,
    #[serde(default)]
    unfiled: bool,
    #[serde(default)]
    include_descendants: bool,
    #[serde(default)]
    include_removed: bool,
    sort: Option<String>,
    direction: Option<String>,
    offset: Option<u64>,
    limit: Option<u64>,
}

#[tauri::command]
pub(crate) async fn credential_list(
    state: State<'_, DesktopCredentialState>,
    request: Option<ListTransport>,
) -> Result<CredentialListResponse, IpcError> {
    let service = state.service.clone();
    let request = request.unwrap_or(ListTransport {
        query: None,
        template_id: None,
        vault_id: None,
        tags: vec![],
        tag_match: None,
        without_tags: false,
        folder: None,
        unfiled: false,
        include_descendants: false,
        include_removed: false,
        sort: None,
        direction: None,
        offset: None,
        limit: None,
    });
    bounded_optional(request.vault_id.as_ref(), 128, "vault id")?;
    if let Some(query) = &request.query {
        bounded(query, 512, "list query")?;
    }
    bounded_vec(&request.tags, 100, "tags")?;
    let sort = match request.sort.as_deref() {
        None | Some("name") => CredentialSort::Name,
        Some("createdAt") => CredentialSort::CreatedAt,
        Some("updatedAt") => CredentialSort::UpdatedAt,
        Some("template") => CredentialSort::Template,
        Some(_) => {
            return Err(ipc_error_named(
                "validation",
                "list sort key is unsupported",
            ));
        }
    };
    let direction = match request.direction.as_deref() {
        None | Some("ascending") => SortDirection::Ascending,
        Some("descending") => SortDirection::Descending,
        Some(_) => {
            return Err(ipc_error_named(
                "validation",
                "list sort direction is unsupported",
            ));
        }
    };
    let offset = usize::try_from(request.offset.unwrap_or(0))
        .map_err(|_| ipc_error_named("validation", "list offset is outside bounds"))?;
    let limit = usize::try_from(request.limit.unwrap_or(50))
        .map_err(|_| ipc_error_named("validation", "list limit is outside bounds"))?;
    if limit == 0 || limit > 100 || offset > 1_000_000 {
        return Err(ipc_error_named(
            "validation",
            "list pagination is outside bounds",
        ));
    }
    tauri::async_runtime::spawn_blocking(move || {
        let page: CredentialListPage = service
            .list_credentials(&ListCredentialsRequest {
                vault_id: request.vault_id,
                case_sensitive: false,
                query: request.query,
                template_id: request.template_id,
                tags: request.tags,
                tag_match: match request.tag_match.as_deref() {
                    None | Some("all") => TagMatch::All,
                    Some("any") => TagMatch::Any,
                    Some(_) => {
                        return Err(ipc_error_named(
                            "validation",
                            "tag match mode is unsupported",
                        ));
                    }
                },
                without_tags: request.without_tags,
                folder: request.folder,
                unfiled: request.unfiled,
                include_descendants: request.include_descendants,
                include_removed: request.include_removed,
                sort,
                direction,
                offset,
                limit,
            })
            .map_err(credential_error)?;
        Ok(CredentialListResponse {
            items: page
                .items
                .iter()
                .map(CredentialSummaryResponse::from)
                .collect(),
            total: page.total,
            offset: page.offset,
            limit: page.limit,
        })
    })
    .await
    .map_err(|_| internal("credential list task failed"))?
}

#[tauri::command]
pub(crate) async fn credential_vaults(
    state: State<'_, DesktopCredentialState>,
) -> Result<VaultListResponse, IpcError> {
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let vaults = service.list_vaults().map_err(credential_error)?;
        Ok(VaultListResponse {
            vaults: vaults.iter().map(VaultSummaryResponse::from).collect(),
        })
    })
    .await
    .map_err(|_| internal("credential vaults task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ReferenceRequest {
    reference: ReferenceTransport,
    vault_id: Option<String>,
}

#[tauri::command]
pub(crate) async fn credential_get(
    state: State<'_, DesktopCredentialState>,
    request: ReferenceRequest,
) -> Result<CredentialDetailsResponse, IpcError> {
    bounded_optional(request.vault_id.as_ref(), 128, "vault id")?;
    let reference = request.reference.into_reference()?;
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let details = service
            .get_credential_details(request.vault_id.as_deref(), &reference)
            .map_err(credential_error)?;
        Ok(CredentialDetailsResponse::from(&details))
    })
    .await
    .map_err(|_| internal("credential get task failed"))?
}

#[tauri::command]
pub(crate) async fn credential_metadata(
    state: State<'_, DesktopCredentialState>,
    request: ReferenceRequest,
) -> Result<CredentialSummaryResponse, IpcError> {
    bounded_optional(request.vault_id.as_ref(), 128, "vault id")?;
    let reference = request.reference.into_reference()?;
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let summary = service
            .get_credential_metadata(request.vault_id.as_deref(), &reference)
            .map_err(credential_error)?;
        Ok(CredentialSummaryResponse::from(&summary))
    })
    .await
    .map_err(|_| internal("credential metadata task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DuplicateCheckRequest {
    name: String,
    vault_id: Option<String>,
}

#[tauri::command]
pub(crate) async fn credential_duplicate_check(
    state: State<'_, DesktopCredentialState>,
    request: DuplicateCheckRequest,
) -> Result<DuplicateCheckResponse, IpcError> {
    bounded(&request.name, 256, "credential name")?;
    bounded_optional(request.vault_id.as_ref(), 128, "vault id")?;
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let matches = service
            .duplicate_name_report(request.vault_id.as_deref(), &request.name)
            .map_err(credential_error)?;
        Ok(DuplicateCheckResponse {
            matches: matches
                .iter()
                .map(CredentialSummaryResponse::from)
                .collect(),
        })
    })
    .await
    .map_err(|_| internal("credential duplicate check task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CreateTransport {
    vault_id: Option<String>,
    template_id: String,
    name: String,
    description: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    folder: Option<String>,
    expires_at: Option<String>,
    rotation_interval_days: Option<u32>,
    #[serde(default)]
    values: Vec<TemplateValueTransport>,
    #[serde(default)]
    custom_fields: Vec<CustomFieldTransport>,
}

#[tauri::command]
pub(crate) async fn credential_create(
    state: State<'_, DesktopCredentialState>,
    request: CreateTransport,
) -> Result<CredentialMutationReceiptResponse, IpcError> {
    bounded(&request.name, 256, "credential name")?;
    bounded(&request.template_id, 128, "template id")?;
    bounded_optional(request.vault_id.as_ref(), 128, "vault id")?;
    if let Some(description) = &request.description {
        bounded(description, 512, "description")?;
    }
    bounded_vec(&request.tags, 100, "tags")?;
    for tag in &request.tags {
        bounded(tag, 64, "tag")?;
    }
    if let Some(expires) = &request.expires_at {
        bounded(expires, 64, "expiration timestamp")?;
    }
    bounded_vec(&request.values, 100, "template values")?;
    bounded_vec(&request.custom_fields, 100, "custom fields")?;
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let template_values = request
            .values
            .into_iter()
            .map(TemplateValueTransport::into_input)
            .collect::<Result<Vec<_>, _>>()?;
        let custom_fields = request
            .custom_fields
            .into_iter()
            .map(CustomFieldTransport::into_input)
            .collect::<Result<Vec<_>, _>>()?;
        let receipt = service
            .create_credential(CreateCredentialRequest {
                vault_id: request.vault_id,
                template_id: request.template_id,
                name: request.name,
                description: request.description,
                folder: request.folder,
                tags: request.tags,
                expires_at: request.expires_at,
                rotation_interval_days: request.rotation_interval_days,
                template_values,
                custom_fields,
            })
            .map_err(credential_error)?;
        Ok(CredentialMutationReceiptResponse::from(&receipt))
    })
    .await
    .map_err(|_| internal("credential create task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FieldUpdateTransport {
    key: String,
    value: MaskedFieldValueTransport,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct UpdateTransport {
    vault_id: Option<String>,
    reference: ReferenceTransport,
    expected_revision: u64,
    #[serde(default)]
    name: MaskedStringTransport,
    #[serde(default)]
    description: MaskedStringTransport,
    #[serde(default)]
    tags: MaskedTagsTransport,
    #[serde(default)]
    expires_at: MaskedStringTransport,
    #[serde(default)]
    rotation_interval_days: MaskedU32Transport,
    #[serde(default)]
    field_updates: Vec<FieldUpdateTransport>,
}

#[tauri::command]
pub(crate) async fn credential_update(
    state: State<'_, DesktopCredentialState>,
    request: UpdateTransport,
) -> Result<CredentialMutationReceiptResponse, IpcError> {
    bounded_optional(request.vault_id.as_ref(), 128, "vault id")?;
    let reference = request.reference.into_reference()?;
    bounded_vec(&request.field_updates, 100, "field updates")?;
    if let MaskedStringTransport::Replace { value } = &request.name {
        bounded(value, 256, "credential name")?;
    }
    if let MaskedStringTransport::Replace { value } = &request.description {
        bounded(value, 512, "description")?;
    }
    if let MaskedStringTransport::Replace { value } = &request.expires_at {
        bounded(value, 64, "expiration timestamp")?;
    }
    if let MaskedTagsTransport::Replace { value } = &request.tags {
        bounded_vec(value, 100, "tags")?;
        for tag in value {
            bounded(tag, 64, "tag")?;
        }
    }
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let field_updates = request
            .field_updates
            .into_iter()
            .map(|update| {
                bounded(&update.key, 128, "field key")?;
                Ok(FieldValueUpdate {
                    key: update.key,
                    value: update.value.into_update()?,
                })
            })
            .collect::<Result<Vec<FieldValueUpdate>, IpcError>>()?;
        let receipt = service
            .update_credential(UpdateCredentialRequest {
                vault_id: request.vault_id,
                reference,
                expected_revision: request.expected_revision,
                name: request.name.into(),
                description: request.description.into(),
                tags: request.tags.into(),
                expires_at: request.expires_at.into(),
                rotation_interval_days: request.rotation_interval_days.into(),
                field_updates,
            })
            .map_err(credential_error)?;
        Ok(CredentialMutationReceiptResponse::from(&receipt))
    })
    .await
    .map_err(|_| internal("credential update task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RenameTransport {
    vault_id: Option<String>,
    reference: ReferenceTransport,
    expected_revision: u64,
    new_name: String,
}

#[tauri::command]
pub(crate) async fn credential_rename(
    state: State<'_, DesktopCredentialState>,
    request: RenameTransport,
) -> Result<CredentialMutationReceiptResponse, IpcError> {
    bounded_optional(request.vault_id.as_ref(), 128, "vault id")?;
    bounded(&request.new_name, 256, "credential name")?;
    let reference = request.reference.into_reference()?;
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .rename_credential(RenameCredentialRequest {
                vault_id: request.vault_id,
                reference,
                expected_revision: request.expected_revision,
                new_name: request.new_name,
            })
            .map_err(credential_error)?;
        Ok(CredentialMutationReceiptResponse::from(&receipt))
    })
    .await
    .map_err(|_| internal("credential rename task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RemoveTransport {
    vault_id: Option<String>,
    reference: ReferenceTransport,
    expected_revision: u64,
    confirmation_name: String,
}

#[tauri::command]
pub(crate) async fn credential_remove(
    state: State<'_, DesktopCredentialState>,
    request: RemoveTransport,
) -> Result<CredentialMutationReceiptResponse, IpcError> {
    bounded_optional(request.vault_id.as_ref(), 128, "vault id")?;
    bounded(&request.confirmation_name, 256, "confirmation name")?;
    let reference = request.reference.into_reference()?;
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .remove_credential(&RemoveCredentialRequest {
                vault_id: request.vault_id,
                reference,
                expected_revision: request.expected_revision,
                confirmation_name: request.confirmation_name,
            })
            .map_err(credential_error)?;
        Ok(CredentialMutationReceiptResponse::from(&receipt))
    })
    .await
    .map_err(|_| internal("credential remove task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct DuplicateTransport {
    vault_id: Option<String>,
    reference: ReferenceTransport,
    new_name: String,
    authorized: bool,
}

#[tauri::command]
pub(crate) async fn credential_duplicate(
    state: State<'_, DesktopCredentialState>,
    request: DuplicateTransport,
) -> Result<CredentialMutationReceiptResponse, IpcError> {
    bounded_optional(request.vault_id.as_ref(), 128, "vault id")?;
    bounded(&request.new_name, 256, "credential name")?;
    let reference = request.reference.into_reference()?;
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .duplicate_credential(&DuplicateCredentialRequest {
                vault_id: request.vault_id,
                reference,
                new_name: request.new_name,
                explicitly_authorized: request.authorized,
            })
            .map_err(credential_error)?;
        Ok(CredentialMutationReceiptResponse::from(&receipt))
    })
    .await
    .map_err(|_| internal("credential duplicate task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RevealTransport {
    vault_id: Option<String>,
    reference: ReferenceTransport,
    field_key: String,
    confirmed: bool,
}

#[tauri::command]
pub(crate) async fn credential_reveal_field(
    state: State<'_, DesktopCredentialState>,
    request: RevealTransport,
) -> Result<RevealedFieldResponse, IpcError> {
    bounded_optional(request.vault_id.as_ref(), 128, "vault id")?;
    if !request.confirmed {
        return Err(ipc_error_named(
            "confirmation-required",
            "field reveal requires explicit confirmation",
        ));
    }
    bounded(&request.field_key, 128, "field key")?;
    let reference = request.reference.into_reference()?;
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let value = service
            .reveal_field(&RevealFieldRequest {
                vault_id: request.vault_id,
                reference,
                field_key: request.field_key,
                confirmed: request.confirmed,
            })
            .map_err(credential_error)?;
        Ok(revealed_response(value))
    })
    .await
    .map_err(|_| internal("credential reveal task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CopyTransport {
    vault_id: Option<String>,
    reference: ReferenceTransport,
    field_key: String,
    confirmed: bool,
    auto_clear_seconds: Option<u64>,
}

#[tauri::command]
pub(crate) async fn credential_copy_field(
    state: State<'_, DesktopCredentialState>,
    request: CopyTransport,
) -> Result<(), IpcError> {
    bounded_optional(request.vault_id.as_ref(), 128, "vault id")?;
    bounded(&request.field_key, 128, "field key")?;
    if request
        .auto_clear_seconds
        .is_some_and(|seconds| seconds > 86_400)
    {
        return Err(ipc_error_named(
            "validation",
            "clipboard auto-clear delay exceeds transport bounds",
        ));
    }
    let reference = request.reference.into_reference()?;
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        service
            .copy_field(&CopyFieldRequest {
                vault_id: request.vault_id,
                reference,
                field_key: request.field_key,
                confirmed: request.confirmed,
                auto_clear_seconds: request.auto_clear_seconds,
            })
            .map_err(credential_error)
    })
    .await
    .map_err(|_| internal("credential copy task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FieldAddTransport {
    vault_id: Option<String>,
    reference: ReferenceTransport,
    expected_revision: u64,
    field: CustomFieldTransport,
}

#[tauri::command]
pub(crate) async fn credential_field_add(
    state: State<'_, DesktopCredentialState>,
    request: FieldAddTransport,
) -> Result<CredentialMutationReceiptResponse, IpcError> {
    bounded_optional(request.vault_id.as_ref(), 128, "vault id")?;
    let reference = request.reference.into_reference()?;
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .add_field(AddFieldRequest {
                vault_id: request.vault_id,
                reference,
                expected_revision: request.expected_revision,
                field: request.field.into_input()?,
            })
            .map_err(credential_error)?;
        Ok(CredentialMutationReceiptResponse::from(&receipt))
    })
    .await
    .map_err(|_| internal("credential field add task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FieldUpdateValueTransport {
    vault_id: Option<String>,
    reference: ReferenceTransport,
    expected_revision: u64,
    field_key: String,
    value: MaskedFieldValueTransport,
}

#[tauri::command]
pub(crate) async fn credential_field_update(
    state: State<'_, DesktopCredentialState>,
    request: FieldUpdateValueTransport,
) -> Result<CredentialMutationReceiptResponse, IpcError> {
    bounded_optional(request.vault_id.as_ref(), 128, "vault id")?;
    bounded(&request.field_key, 128, "field key")?;
    let reference = request.reference.into_reference()?;
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .update_field(UpdateFieldRequest {
                vault_id: request.vault_id,
                reference,
                expected_revision: request.expected_revision,
                field_key: request.field_key,
                value: request.value.into_update()?,
            })
            .map_err(credential_error)?;
        Ok(CredentialMutationReceiptResponse::from(&receipt))
    })
    .await
    .map_err(|_| internal("credential field update task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FieldLabelUpdateTransport {
    vault_id: Option<String>,
    reference: ReferenceTransport,
    expected_revision: u64,
    field_key: String,
    new_label: String,
}

/// Relabels one inline custom field. The transport carries no secret
/// material: labels are non-secret display metadata, stable field IDs/keys
/// are immutable, and template-owned fields fail closed as `unsupported`
/// inside the shared service rather than in this adapter.
#[tauri::command]
pub(crate) async fn credential_field_update_label(
    state: State<'_, DesktopCredentialState>,
    request: FieldLabelUpdateTransport,
) -> Result<CredentialMutationReceiptResponse, IpcError> {
    bounded_optional(request.vault_id.as_ref(), 128, "vault id")?;
    bounded(&request.field_key, 128, "field key")?;
    bounded(&request.new_label, 256, "field label")?;
    let reference = request.reference.into_reference()?;
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .update_custom_field_label(&UpdateCustomFieldLabelRequest {
                vault_id: request.vault_id,
                reference,
                expected_revision: request.expected_revision,
                field_key: request.field_key,
                new_label: request.new_label,
            })
            .map_err(credential_error)?;
        Ok(CredentialMutationReceiptResponse::from(&receipt))
    })
    .await
    .map_err(|_| internal("credential field label update task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FieldRemoveTransport {
    vault_id: Option<String>,
    reference: ReferenceTransport,
    expected_revision: u64,
    field_key: String,
    confirmed: bool,
}

#[tauri::command]
pub(crate) async fn credential_field_remove(
    state: State<'_, DesktopCredentialState>,
    request: FieldRemoveTransport,
) -> Result<CredentialMutationReceiptResponse, IpcError> {
    bounded_optional(request.vault_id.as_ref(), 128, "vault id")?;
    if !request.confirmed {
        return Err(ipc_error_named(
            "confirmation-required",
            "field removal requires explicit confirmation",
        ));
    }
    bounded(&request.field_key, 128, "field key")?;
    let reference = request.reference.into_reference()?;
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .remove_field(&RemoveFieldRequest {
                vault_id: request.vault_id,
                reference,
                expected_revision: request.expected_revision,
                field_key: request.field_key,
                confirmed: request.confirmed,
            })
            .map_err(credential_error)?;
        Ok(CredentialMutationReceiptResponse::from(&receipt))
    })
    .await
    .map_err(|_| internal("credential field remove task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FieldReorderTransport {
    vault_id: Option<String>,
    reference: ReferenceTransport,
    expected_revision: u64,
    ordered_keys: Vec<String>,
}

#[tauri::command]
pub(crate) async fn credential_field_reorder(
    state: State<'_, DesktopCredentialState>,
    request: FieldReorderTransport,
) -> Result<CredentialMutationReceiptResponse, IpcError> {
    bounded_vec(&request.ordered_keys, 100, "ordered field keys")?;
    for key in &request.ordered_keys {
        bounded(key, 128, "field key")?;
    }
    bounded_optional(request.vault_id.as_ref(), 128, "vault id")?;
    let reference = request.reference.into_reference()?;
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let receipt = service
            .reorder_fields(&ReorderFieldsRequest {
                vault_id: request.vault_id,
                reference,
                expected_revision: request.expected_revision,
                ordered_keys: request.ordered_keys,
            })
            .map_err(credential_error)?;
        Ok(CredentialMutationReceiptResponse::from(&receipt))
    })
    .await
    .map_err(|_| internal("credential field reorder task failed"))?
}

#[tauri::command]
pub(crate) async fn template_list(
    state: State<'_, DesktopCredentialState>,
) -> Result<TemplateListResponse, IpcError> {
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        Ok(TemplateListResponse {
            templates: service
                .list_templates()
                .iter()
                .map(CredentialTemplateMetadataResponse::from)
                .collect(),
        })
    })
    .await
    .map_err(|_| internal("template list task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TemplateIdRequest {
    template_id: String,
}

#[tauri::command]
pub(crate) async fn template_get(
    state: State<'_, DesktopCredentialState>,
    request: TemplateIdRequest,
) -> Result<CredentialTemplateDetailResponse, IpcError> {
    bounded(&request.template_id, 128, "template id")?;
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let detail = service
            .template_details(&request.template_id)
            .map_err(credential_error)?;
        Ok(CredentialTemplateDetailResponse::from(&detail))
    })
    .await
    .map_err(|_| internal("template get task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TemplateValidateTransport {
    template_id: String,
    name: Option<String>,
    #[serde(default)]
    values: Vec<TemplateValueTransport>,
    #[serde(default)]
    custom_fields: Vec<CustomFieldTransport>,
}

#[tauri::command]
pub(crate) async fn template_validate(
    state: State<'_, DesktopCredentialState>,
    request: TemplateValidateTransport,
) -> Result<TemplateValidationResponse, IpcError> {
    bounded(&request.template_id, 128, "template id")?;
    if let Some(name) = &request.name {
        bounded(name, 256, "credential name")?;
    }
    bounded_vec(&request.values, 100, "template values")?;
    bounded_vec(&request.custom_fields, 100, "custom fields")?;
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let values = request
            .values
            .into_iter()
            .map(TemplateValueTransport::into_input)
            .collect::<Result<Vec<_>, _>>()?;
        let custom_fields = request
            .custom_fields
            .into_iter()
            .map(CustomFieldTransport::into_input)
            .collect::<Result<Vec<_>, _>>()?;
        let result = service.validate_template_draft(TemplateDraftRequest {
            template_id: request.template_id,
            name: request.name,
            values,
            custom_fields,
        });
        Ok(TemplateValidationResponse {
            template_id: result.template_id,
            valid: result.valid,
            issues: result
                .issues
                .iter()
                .map(CredentialValidationIssueResponse::from)
                .collect(),
        })
    })
    .await
    .map_err(|_| internal("template validate task failed"))?
}

#[tauri::command]
pub(crate) async fn template_create(
    state: State<'_, DesktopCredentialState>,
) -> Result<(), IpcError> {
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        service.create_template().map_err(credential_error)
    })
    .await
    .map_err(|_| internal("template create task failed"))?
}

#[tauri::command]
pub(crate) async fn template_update(
    state: State<'_, DesktopCredentialState>,
) -> Result<(), IpcError> {
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        service.update_template().map_err(credential_error)
    })
    .await
    .map_err(|_| internal("template update task failed"))?
}

#[tauri::command]
pub(crate) async fn template_remove(
    state: State<'_, DesktopCredentialState>,
) -> Result<(), IpcError> {
    let service = state.service.clone();
    tauri::async_runtime::spawn_blocking(move || {
        service.remove_template().map_err(credential_error)
    })
    .await
    .map_err(|_| internal("template remove task failed"))?
}

#[cfg(test)]
mod tests {
    use super::{
        EnvironmentEntryTransport, FieldLabelUpdateTransport, FieldValueTransport,
        MaskedFieldValueTransport, MaskedStringTransport, ReferenceTransport, credential_error,
        revealed_response,
    };
    use crate::modules::credential::domain::{CredentialError, FieldValueInput, MaskedUpdate};
    use crate::modules::credential::service::RevealedFieldValue;
    use crate::security::secrets::SecretString;

    #[test]
    fn reference_requires_exactly_one_selector() {
        let parsed: ReferenceTransport =
            serde_json::from_str(r#"{"id":"item_1"}"#).expect("single id reference parses");
        assert!(parsed.into_reference().is_ok());
        let empty: ReferenceTransport = serde_json::from_str(r"{}").expect("empty parses");
        assert!(empty.into_reference().is_err());
        let both: ReferenceTransport =
            serde_json::from_str(r#"{"id":"item_1","name":"x"}"#).expect("dual parses");
        assert!(both.into_reference().is_err());
    }

    #[test]
    fn field_value_transport_rejects_unknown_kind_and_unknown_fields() {
        assert!(serde_json::from_str::<FieldValueTransport>(r#"{"kind":"bogus"}"#).is_ok());
        assert!(
            serde_json::from_str::<FieldValueTransport>(r#"{"kind":"bogus","extra":1}"#).is_err()
        );
        let transport: FieldValueTransport =
            serde_json::from_str(r#"{"kind":"bogus"}"#).expect("parse");
        assert!(transport.into_input().is_err());
    }

    #[test]
    fn secret_field_values_parse_into_zeroizing_inputs() {
        let transport: FieldValueTransport =
            serde_json::from_str(r#"{"kind":"secret","value":"s3cr3t"}"#).expect("parse");
        let input = transport.into_input().expect("input");
        match input {
            FieldValueInput::Secret(secret) => assert_eq!(secret.expose_secret(), "s3cr3t"),
            _ => panic!("expected secret input"),
        }
    }

    #[test]
    fn masked_field_value_replace_requires_inner_value() {
        let transport: MaskedFieldValueTransport =
            serde_json::from_str(r#"{"kind":"replace","value":{"kind":"boolean","flag":true}}"#)
                .expect("parse");
        match transport.into_update().expect("update") {
            MaskedUpdate::Replace(FieldValueInput::Boolean(flag)) => assert!(flag),
            _ => panic!("expected boolean replacement"),
        }
        let keep: MaskedFieldValueTransport =
            serde_json::from_str(r#"{"kind":"keep"}"#).expect("parse");
        assert!(matches!(keep.into_update(), Ok(MaskedUpdate::Keep)));
    }

    #[test]
    fn masked_string_defaults_to_keep() {
        let transport: MaskedStringTransport = serde_json::from_str(r#"{"kind":"keep"}"#).unwrap();
        assert!(matches!(
            MaskedUpdate::<String>::from(transport),
            MaskedUpdate::Keep
        ));
    }

    #[test]
    fn environment_entries_keep_secret_flags() {
        let entry: EnvironmentEntryTransport =
            serde_json::from_str(r#"{"key":"API_KEY","value":"v","secret":true}"#).expect("parse");
        let input = entry.into_input().expect("input");
        assert_eq!(input.key, "API_KEY");
        match input.value {
            crate::modules::credential::domain::EnvironmentMapValueInput::Secret(secret) => {
                assert_eq!(secret.expose_secret(), "v");
            }
            crate::modules::credential::domain::EnvironmentMapValueInput::Text(_) => {
                panic!("expected secret env value");
            }
        }
    }

    #[test]
    fn field_label_transport_shape_is_strictly_bounded() {
        let parsed: FieldLabelUpdateTransport = serde_json::from_str(
            r#"{
                "vaultId":"vault_1",
                "reference":{"id":"item_1"},
                "expectedRevision":3,
                "fieldKey":"api_token",
                "newLabel":"Secondary token"
            }"#,
        )
        .expect("camelCase label transport parses");
        assert_eq!(parsed.expected_revision, 3);
        assert_eq!(parsed.field_key, "api_token");
        assert_eq!(parsed.new_label, "Secondary token");
        assert!(matches!(
            parsed.reference.into_reference(),
            Ok(crate::modules::credential::service::CredentialReference::Id(_))
        ));

        // Unknown fields and wrong casing fail closed at the transport layer.
        assert!(
            serde_json::from_str::<FieldLabelUpdateTransport>(
                r#"{"reference":{"id":"item_1"},"expectedRevision":1,"fieldKey":"k","newLabel":"x","extra":1}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<FieldLabelUpdateTransport>(
                r#"{"reference":{"id":"item_1"},"expectedRevision":1,"field_key":"k","new_label":"x"}"#
            )
            .is_err(),
            "snake_case duplicates of the camelCase contract must not parse"
        );

        // The relabel transport must not accept any secret-bearing keys.
        assert!(
            serde_json::from_str::<FieldLabelUpdateTransport>(
                r#"{"reference":{"id":"item_1"},"expectedRevision":1,"fieldKey":"k","newLabel":"x","value":"secret"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn locked_and_unsupported_map_to_stable_categories() {
        let locked = credential_error(CredentialError::Locked);
        assert_eq!(locked.category, "authentication");
        assert!(locked.message.contains("locked"));
        let unsupported = credential_error(CredentialError::UnsupportedTemplatePersistence);
        assert_eq!(unsupported.category, "unsupported");
        let denied = credential_error(CredentialError::AuthorizationDenied);
        assert_eq!(denied.category, "authorization-denied");
        let confirm = credential_error(CredentialError::ConfirmationRequired);
        assert_eq!(confirm.category, "confirmation-required");
    }

    #[test]
    fn revealed_serialization_is_typed() {
        let value = serde_json::to_value(revealed_response(RevealedFieldValue::Secret(
            SecretString::new("abc"),
        )))
        .expect("serialize secret reveal");
        assert_eq!(value["kind"], "secret");
        assert_eq!(value["value"], "abc");
        let codes =
            serde_json::to_value(revealed_response(RevealedFieldValue::RecoveryCodes(vec![
                SecretString::new("one"),
            ])))
            .expect("serialize recovery-code reveal");
        assert_eq!(codes["kind"], "recoveryCodes");
        assert_eq!(codes["values"][0], "one");
        let empty = serde_json::to_value(revealed_response(RevealedFieldValue::Empty))
            .expect("serialize empty reveal");
        assert_eq!(empty, serde_json::json!({"kind":"empty"}));
    }
}
