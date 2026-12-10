//! Shared thin-adapter helpers for credential routes.
//!
//! These helpers only map parsed CLI arguments onto the shared
//! [`CredentialService`] API and render its typed results. All validation,
//! authorization, persistence, and cryptography remain inside the service.
//!
//! # Protected stdin-frame contract
//!
//! Credential commands consume protected stdin frames in exactly this order
//! (each frame is one strict-UTF-8 line, CRLF normalized, at most 1 MiB):
//!
//! 1. `--passphrase-stdin` — the key-file passphrase (one frame).
//! 2. `--database-url-stdin` — the MongoDB connection URI (one frame;
//!    `--mongo-uri-stdin` is accepted as an alias).
//! 3. Command stdin options, in command-spec declaration order (for example
//!    `--value-stdin`, `--values-stdin`, or `--definition-stdin`).
//!
//! All frames are read in one bounded pass by the shared
//! [`read_secret_frames`] parser; handlers receive the leftover command frames
//! from [`unlock`]. When no stdin flags are present and the terminal is a TTY,
//! the passphrase is collected through a masked `dialoguer` prompt instead.
//! Non-interactive invocations without the required stdin flags fail fast with
//! a usage error and never block on a hidden prompt.

use std::collections::VecDeque;
use std::io::IsTerminal;
use std::sync::Arc;

use base64::Engine as _;
use clap::ArgMatches;
use clap::parser::ValueSource;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::commands::init::frames::read_secret_frames;
use crate::core::context::AppContext;
use crate::core::contracts::CommandOutcome;
use crate::core::errors::{AppError, ErrorCode};
use crate::modules::credential::domain::{
    CredentialDetails, CredentialError, CredentialField, CredentialFieldType, CredentialSummary,
    EnvironmentMapEntryInput, EnvironmentMapValueInput, FieldOrigin, FieldValueInput,
    FieldValueState, MaskedUpdate,
};
use crate::modules::credential::service::{
    AccessStatus, CredentialService, RevealFieldRequest, RevealedFieldValue, UnlockRequest,
};
use crate::presentation::terminal::sanitize_control_text;
use crate::security::secrets::SecretString;

/// Resolves the composed credential service.
pub(crate) fn service(context: &AppContext) -> Result<Arc<CredentialService>, AppError> {
    context
        .services()
        .credential_service::<CredentialService>()
        .map_err(|_| {
            AppError::internal(
                "The credential service is not composed; credential commands cannot run.",
            )
        })
}

/// Maps the typed credential-domain error onto the stable CLI error classes.
pub(crate) fn credential_error(error: CredentialError) -> AppError {
    let (code, message) = match error {
        CredentialError::Validation(message) => (ErrorCode::UsageError, message),
        CredentialError::Authentication | CredentialError::Locked => (
            ErrorCode::AuthenticationFailed,
            "Credential unlock authentication failed.".to_owned(),
        ),
        CredentialError::NotFound => (
            ErrorCode::CredentialMissing,
            "The requested credential object was not found.".to_owned(),
        ),
        CredentialError::ArtifactMissing => (
            ErrorCode::CredentialMissing,
            "The vault or owner key file for this profile is missing from this device. Restore the files before unlocking.".to_owned(),
        ),
        CredentialError::AuthorizationDenied | CredentialError::CrossVault => (
            ErrorCode::AuthorizationDenied,
            "Credential authorization denied.".to_owned(),
        ),
        CredentialError::ConfirmationRequired => (
            ErrorCode::ConfirmationRequired,
            "Explicit confirmation is required.".to_owned(),
        ),
        CredentialError::Ambiguous => (
            ErrorCode::UsageError,
            "The credential reference is ambiguous.".to_owned(),
        ),
        CredentialError::DuplicateName => (
            ErrorCode::UsageError,
            "An active credential with this name already exists in the vault.".to_owned(),
        ),
        CredentialError::DuplicateFieldKey => (
            ErrorCode::UsageError,
            "The field key is duplicated within the credential.".to_owned(),
        ),
        CredentialError::Conflict => (
            ErrorCode::RevisionConflict,
            "The credential changed concurrently; retry the operation.".to_owned(),
        ),
        CredentialError::StorageAmbiguous => (
            ErrorCode::DatastoreFailure,
            "The credential datastore state or mutation outcome is ambiguous; reconcile it before retrying.".to_owned(),
        ),
        CredentialError::Storage => (
            ErrorCode::DatastoreFailure,
            "The credential datastore operation failed.".to_owned(),
        ),
        CredentialError::Malformed | CredentialError::Crypto => (
            ErrorCode::SecurityIntegrityFailure,
            "The credential payload is malformed or failed integrity verification.".to_owned(),
        ),
        CredentialError::Unsupported => (
            ErrorCode::UnclassifiedFailure,
            "The operation is unsupported by the credential projection.".to_owned(),
        ),
        CredentialError::Internal => (
            ErrorCode::UnclassifiedFailure,
            "An internal credential service error occurred.".to_owned(),
        ),
    };
    AppError::new(code, message)
}

/// Whether an option id exists in this leaf's clap shape.
pub(crate) fn has_arg(matches: &ArgMatches, id: &str) -> bool {
    matches.try_contains_id(id).unwrap_or(false)
}

/// Whether a boolean flag id exists and was set.
pub(crate) fn flag(matches: &ArgMatches, id: &str) -> bool {
    has_arg(matches, id) && matches.get_flag(id)
}

/// Whether an option value was explicitly supplied on the command line rather
/// than coming from a declared default.
pub(crate) fn explicit(matches: &ArgMatches, id: &str) -> Option<String> {
    if !has_arg(matches, id) || matches.value_source(id) != Some(ValueSource::CommandLine) {
        return None;
    }
    matches.get_one::<String>(id).cloned()
}

/// Builds a usage-class adapter error.
pub(crate) fn usage(message: impl Into<String>) -> AppError {
    AppError::usage(message)
}

/// Structured `--context/--service/--item` reference used by legacy routes.
pub(crate) fn structured_reference(
    matches: &ArgMatches,
) -> Result<crate::modules::credential::service::CredentialReference, AppError> {
    use crate::modules::credential::service::CredentialReference;
    let context = explicit(matches, "context")
        .ok_or_else(|| usage("a --context project name is required"))?;
    let service =
        explicit(matches, "service").ok_or_else(|| usage("a --service name is required"))?;
    let item = explicit(matches, "item").unwrap_or_else(|| {
        matches
            .get_one::<String>("title")
            .or_else(|| matches.get_one::<String>("name"))
            .cloned()
            .unwrap_or_default()
    });
    if item.is_empty() {
        return Err(usage("an item title is required"));
    }
    Ok(CredentialReference::Structured {
        context,
        service,
        item,
    })
}

/// Name/id reference used by flat routes.
pub(crate) fn name_reference(
    name: &str,
    id: Option<String>,
) -> crate::modules::credential::service::CredentialReference {
    use crate::modules::credential::service::CredentialReference;
    match id {
        Some(id) => CredentialReference::Id(id),
        None => CredentialReference::Name(name.to_owned()),
    }
}

/// Reads every protected stdin frame in one bounded pass and returns them in
/// contract order.
fn read_frames(count: usize) -> Result<VecDeque<SecretString>, AppError> {
    let mut stdin = std::io::stdin().lock();
    read_secret_frames(&mut stdin, count)
        .map(VecDeque::from)
        .map_err(|error| usage(error.message()))
}

/// Base64-decodes a protected frame into owned text for `--value-stdin-base64`.
pub(crate) fn decode_base64_frame(frame: &SecretString) -> Result<String, AppError> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(frame.expose_secret().trim())
        .map_err(|_| usage("the base64 stdin frame is not valid base64"))?;
    String::from_utf8(bytes).map_err(|_| usage("the base64 stdin frame is not valid UTF-8"))
}

/// Unlocks the invocation-scoped credential service.
///
/// `command_frame_count` is the number of trailing stdin frames the calling
/// command declared; they are consumed after the passphrase and MongoDB URI
/// frames and returned to the caller.
///
/// # Errors
/// Returns a usage error for non-interactive invocation without
/// `--passphrase-stdin`, for explicitly supplied routing overrides the engine
/// cannot honor, or for malformed protected stdin frames.
pub(crate) fn unlock(
    matches: &ArgMatches,
    context: &AppContext,
    command_frame_count: usize,
) -> Result<(Arc<CredentialService>, VecDeque<SecretString>), AppError> {
    let service = service(context)?;

    // Explicit routing overrides the engine cannot honor fail closed rather
    // than being silently ignored. `session` is a boolean switch; the other
    // overrides are value options (some with declared defaults), so they must
    // be probed through their own value shape rather than a shared accessor.
    if flag(matches, "session") {
        return Err(usage(
            "--session is not supported by the credential engine; routing comes from the datastore profile (see `kavrix db profile`).",
        ));
    }
    for id in ["data-file", "key-file", "database", "collection"] {
        if explicit(matches, id).is_some() {
            return Err(usage(format!(
                "--{id} is not supported by the credential engine; routing comes from the datastore profile (see `kavrix db profile`)."
            )));
        }
    }
    if let Some(datastore) = explicit(matches, "datastore")
        && !matches!(datastore.as_str(), "file" | "local")
    {
        return Err(usage(
            "--datastore overrides are not supported by the credential engine; routing comes from the datastore profile.",
        ));
    }

    let passphrase_stdin = flag(matches, "passphrase-stdin");
    let mongo_stdin = flag(matches, "database-url-stdin") || flag(matches, "mongo-uri-stdin");
    let frame_count =
        usize::from(passphrase_stdin) + usize::from(mongo_stdin) + command_frame_count;
    if frame_count > crate::commands::init::frames::MAX_ONBOARDING_FRAMES {
        return Err(usage(
            "the command requires more protected stdin frames than the documented maximum of 5",
        ));
    }

    let mut frames = if frame_count > 0 {
        read_frames(frame_count)?
    } else {
        VecDeque::new()
    };

    let passphrase = if passphrase_stdin {
        frames.pop_front().unwrap_or_else(|| SecretString::new(""))
    } else if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        let value = dialoguer::Password::new()
            .with_prompt("Vault passphrase")
            .interact()
            .map_err(|_| usage("the vault passphrase could not be read from the terminal"))?;
        SecretString::new(value)
    } else {
        return Err(usage(
            "non-interactive use requires --passphrase-stdin to supply the vault passphrase as the first protected stdin frame",
        ));
    };

    let mongo_uri = if mongo_stdin {
        frames.pop_front()
    } else {
        None
    };

    let status = service
        .unlock(&UnlockRequest {
            passphrase,
            profile_id: explicit(matches, "profile"),
            config_dir: explicit(matches, "config-dir")
                .or_else(|| explicit(matches, "profile-config-dir")),
            vault_id: explicit(matches, "vault"),
            mongo_uri,
            allow_insecure_transport: flag(matches, "allow-insecure-transport"),
        })
        .map_err(credential_error)?;
    let _ = status;
    Ok((service, frames))
}

/// Convenience wrapper for commands that consume no command stdin frames.
pub(crate) fn unlocked_service(
    matches: &ArgMatches,
    context: &AppContext,
) -> Result<Arc<CredentialService>, AppError> {
    unlock(matches, context, 0).map(|(service, _)| service)
}

/// Fetches redacted details for the expected-revision precondition used by
/// mutations.
pub(crate) fn details_for(
    service: &CredentialService,
    matches: &ArgMatches,
    reference: &crate::modules::credential::service::CredentialReference,
) -> Result<CredentialDetails, AppError> {
    service
        .get_credential_details(explicit(matches, "vault").as_deref(), reference)
        .map_err(credential_error)
}

fn state_json(state: FieldValueState) -> Value {
    match state {
        FieldValueState::Missing => json!({"state": "missing"}),
        FieldValueState::Empty => json!({"state": "empty"}),
        FieldValueState::Inapplicable => json!({"state": "inapplicable"}),
        FieldValueState::Unreadable => json!({"state": "unreadable"}),
        FieldValueState::Present {
            redacted,
            element_count,
        } => json!({
            "state": "present",
            "redacted": redacted,
            "elementCount": element_count,
        }),
    }
}

/// Serializes one field to a secret-free JSON object. Values are never
/// included; only [`FieldValueState`] metadata is emitted.
fn field_json(field: &CredentialField) -> Value {
    json!({
        "id": field.id,
        "key": field.key.as_str(),
        "label": sanitize_control_text(&field.label),
        "type": field.field_type.legacy_wire_name(),
        "origin": match field.origin {
            FieldOrigin::Template => "template",
            FieldOrigin::Custom => "custom",
        },
        "required": field.required,
        "sensitive": field.sensitive,
        "repeatable": field.repeatable,
        "copyable": field.copyable,
        "value": state_json(field.value_state),
    })
}

/// Serializes secret-free credential details.
pub(crate) fn details_json(details: &CredentialDetails) -> Value {
    json!({
        "id": details.id.as_str(),
        "vaultId": details.vault_id.as_str(),
        "name": sanitize_control_text(&details.name),
        "description": details.description.as_deref().map(sanitize_control_text),
        "templateId": details.template_id.as_str(),
        "templateVersion": details.template_version,
        "fields": details.fields.iter().map(field_json).collect::<Vec<_>>(),
        "tags": details.tags.iter().map(|tag| sanitize_control_text(tag)).collect::<Vec<_>>(),
        "createdAt": details.created_at,
        "updatedAt": details.updated_at,
        "expiresAt": details.expires_at,
        "rotationIntervalDays": details.rotation_interval_days,
        "lastRotatedAt": details.last_rotated_at,
        "revision": details.revision,
        "deletedAt": details.deleted_at,
        "favorite": details.favorite,
        "productionSensitive": details.production_sensitive,
    })
}

/// Serializes a secret-free credential summary.
pub(crate) fn summary_json(summary: &CredentialSummary) -> Value {
    json!({
        "id": summary.id.as_str(),
        "vaultId": summary.vault_id.as_str(),
        "name": sanitize_control_text(&summary.name),
        "description": summary.description.as_deref().map(sanitize_control_text),
        "templateId": summary.template_id.as_str(),
        "tags": summary.tags.iter().map(|tag| sanitize_control_text(tag)).collect::<Vec<_>>(),
        "createdAt": summary.created_at,
        "updatedAt": summary.updated_at,
        "revision": summary.revision,
        "deletedAt": summary.deleted_at,
        "expiresAt": summary.expires_at,
    })
}

fn field_state_text(state: FieldValueState) -> String {
    match state {
        FieldValueState::Missing => "missing".to_owned(),
        FieldValueState::Empty => "empty".to_owned(),
        FieldValueState::Inapplicable => "inapplicable".to_owned(),
        FieldValueState::Unreadable => "unreadable".to_owned(),
        FieldValueState::Present {
            redacted,
            element_count,
        } => {
            if element_count > 1 {
                format!("present (redacted, {element_count} elements)")
            } else if redacted {
                "present (redacted)".to_owned()
            } else {
                "present".to_owned()
            }
        }
    }
}

/// Renders secret-free human-readable credential details.
pub(crate) fn details_text(details: &CredentialDetails) -> String {
    use std::fmt::Write as _;
    let mut output = String::new();
    let _ = writeln!(output, "Name: {}", sanitize_control_text(&details.name));
    let _ = writeln!(output, "Id: {}", details.id.as_str());
    let _ = writeln!(output, "Template: {}", details.template_id.as_str());
    if let Some(description) = &details.description {
        let _ = writeln!(
            output,
            "Description: {}",
            sanitize_control_text(description)
        );
    }
    if !details.tags.is_empty() {
        let _ = writeln!(
            output,
            "Tags: {}",
            details
                .tags
                .iter()
                .map(|tag| sanitize_control_text(tag))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let _ = writeln!(output, "Created: {}", details.created_at);
    let _ = writeln!(output, "Updated: {}", details.updated_at);
    let _ = writeln!(output, "Revision: {}", details.revision);
    output.push_str("Fields:\n");
    for field in &details.fields {
        let _ = writeln!(
            output,
            "  {} ({}) — {}",
            sanitize_control_text(&field.label),
            field.field_type.legacy_wire_name(),
            field_state_text(field.value_state),
        );
    }
    output
}

/// Renders one compact human summary line per credential.
pub(crate) fn summary_text(summaries: &[CredentialSummary]) -> String {
    let mut output = String::new();
    for summary in summaries {
        output.push_str(&sanitize_control_text(&summary.name));
        output.push('\n');
    }
    output
}

/// JSON success outcome. Values are assumed already secret-free.
pub(crate) fn json_outcome(value: &Value) -> Result<CommandOutcome, AppError> {
    serde_json::to_string(value)
        .map(CommandOutcome::with_stdout)
        .map_err(|_| AppError::internal("output serialization failed"))
}

/// Human success outcome (control-sanitized text supplied by the caller).
pub(crate) fn text_outcome(text: impl Into<String>) -> CommandOutcome {
    CommandOutcome::with_stdout(text.into())
}

/// Whether machine output was requested for this leaf.
pub(crate) fn json_requested(matches: &ArgMatches, json_flag: bool) -> bool {
    json_flag || flag(matches, "json")
}

/// Converts a revealed field value to owned plaintext for an explicitly
/// authorized `--reveal` print. The result is zeroizing.
pub(crate) fn revealed_text(value: &RevealedFieldValue) -> Zeroizing<String> {
    let text = match value {
        RevealedFieldValue::Empty => String::new(),
        RevealedFieldValue::Text(text) => text.clone(),
        RevealedFieldValue::Secret(secret) => secret.expose_secret().to_owned(),
        RevealedFieldValue::Number(number) => number.to_string(),
        RevealedFieldValue::Boolean(flag) => flag.to_string(),
        RevealedFieldValue::MultipleText(texts) => texts.join("\n"),
        RevealedFieldValue::MultipleSecret(secrets)
        | RevealedFieldValue::RecoveryCodes(secrets) => secrets
            .iter()
            .map(|secret| secret.expose_secret().to_owned())
            .collect::<Vec<_>>()
            .join("\n"),
        RevealedFieldValue::EnvironmentMap(entries) => entries
            .iter()
            .map(|entry| {
                let value = match &entry.value {
                    EnvironmentMapValueInput::Text(text) => text.clone(),
                    EnvironmentMapValueInput::Secret(secret) => secret.expose_secret().to_owned(),
                };
                format!("{}={}", entry.key, value)
            })
            .collect::<Vec<_>>()
            .join("\n"),
    };
    Zeroizing::new(text)
}

/// Reveals one field with an explicit `--reveal`-style confirmation already
/// collected by the caller.
pub(crate) fn reveal(
    service: &CredentialService,
    matches: &ArgMatches,
    reference: &crate::modules::credential::service::CredentialReference,
    field_key: &str,
    base64: bool,
) -> Result<CommandOutcome, AppError> {
    let value = service
        .reveal_field(&RevealFieldRequest {
            vault_id: explicit(matches, "vault"),
            reference: reference.clone(),
            field_key: field_key.to_owned(),
            confirmed: true,
        })
        .map_err(credential_error)?;
    let text = revealed_text(&value);
    if base64 {
        let encoded = base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
        Ok(CommandOutcome::with_stdout(encoded))
    } else {
        Ok(CommandOutcome::with_stdout(text.to_string()))
    }
}

/// Chooses the primary secret field for flat `--reveal`: the `value` key when
/// present, otherwise the single sensitive field.
pub(crate) fn primary_secret_key(details: &CredentialDetails) -> Result<String, AppError> {
    if details
        .fields
        .iter()
        .any(|field| field.key.as_str() == "value" && field.sensitive)
    {
        return Ok("value".to_owned());
    }
    let sensitive: Vec<&CredentialField> = details
        .fields
        .iter()
        .filter(|field| field.sensitive)
        .collect();
    if sensitive.len() == 1 {
        return Ok(sensitive[0].key.as_str().to_owned());
    }
    Err(usage(
        "this credential has no single primary secret field; use `kavrix credential field get <name> <key> --reveal`",
    ))
}

/// Maps one JSON value onto the typed field-value input for a field type.
/// Scalars, arrays (repeatable/recovery/environment-map fields), and
/// environment-map objects are supported.
pub(crate) fn field_value_from_json(
    field_type: CredentialFieldType,
    sensitive: bool,
    value: &Value,
) -> Result<FieldValueInput, AppError> {
    match value {
        Value::String(text) => Ok(if sensitive {
            FieldValueInput::Secret(SecretString::new(text.clone()))
        } else {
            FieldValueInput::Text(text.clone())
        }),
        Value::Number(number) => number
            .as_f64()
            .filter(|value| value.is_finite())
            .map(FieldValueInput::Number)
            .ok_or_else(|| usage("field number values must be finite JSON numbers")),
        Value::Bool(flag) => Ok(FieldValueInput::Boolean(*flag)),
        Value::Array(elements) => {
            if field_type == CredentialFieldType::EnvironmentMap {
                return Err(usage(
                    "environment-map fields expect a JSON object of key/value entries",
                ));
            }
            let mut texts = Vec::with_capacity(elements.len());
            for element in elements {
                let Value::String(text) = element else {
                    return Err(usage("array field values must contain only strings"));
                };
                texts.push(text.clone());
            }
            if field_type == CredentialFieldType::RecoveryCodes {
                return Ok(FieldValueInput::RecoveryCodes(
                    texts.into_iter().map(SecretString::new).collect(),
                ));
            }
            Ok(if sensitive {
                FieldValueInput::MultipleSecret(texts.into_iter().map(SecretString::new).collect())
            } else {
                FieldValueInput::MultipleText(texts)
            })
        }
        Value::Object(map) => {
            if field_type != CredentialFieldType::EnvironmentMap {
                return Err(usage(
                    "object field values are only supported for environment-map fields",
                ));
            }
            let mut entries = Vec::with_capacity(map.len());
            for (key, entry) in map {
                let value = match entry {
                    Value::String(text) => {
                        EnvironmentMapValueInput::Secret(SecretString::new(text.clone()))
                    }
                    Value::Object(inner) => match inner.get("value").and_then(Value::as_str) {
                        Some(text)
                            if inner.get("sensitive").and_then(Value::as_bool) == Some(false) =>
                        {
                            EnvironmentMapValueInput::Text(text.to_owned())
                        }
                        Some(text) => {
                            EnvironmentMapValueInput::Secret(SecretString::new(text.to_owned()))
                        }
                        _ => {
                            return Err(usage(
                                "environment-map object entries use {\"value\": \"..\", \"sensitive\": bool}",
                            ));
                        }
                    },
                    _ => {
                        return Err(usage(
                            "environment-map entries must be strings or {\"value\": \"..\"} objects",
                        ));
                    }
                };
                entries.push(EnvironmentMapEntryInput {
                    key: key.clone(),
                    value,
                });
            }
            Ok(FieldValueInput::EnvironmentMap(entries))
        }
        Value::Null => Err(usage(
            "null field values are not accepted; omit the key or use the clear action",
        )),
    }
}

/// Parses a `--values-stdin` JSON object into inline field inputs. Each key
/// becomes one field whose type is inferred from the JSON value shape:
/// strings are text, numbers are numbers, booleans are booleans, and arrays
/// of strings/objects become multiple-text or environment-map fields.
pub(crate) fn fields_from_json(
    raw: &str,
) -> Result<Vec<crate::modules::credential::service::CustomFieldInput>, AppError> {
    let value: Value = serde_json::from_str(raw)
        .map_err(|_| usage("the --values-stdin frame is not valid JSON"))?;
    let Value::Object(map) = value else {
        return Err(usage("the --values-stdin frame must be a JSON object"));
    };
    let mut fields = Vec::with_capacity(map.len());
    for (key, entry) in map {
        let field_type = match &entry {
            Value::String(_) => CredentialFieldType::Text,
            Value::Number(_) => CredentialFieldType::Number,
            Value::Bool(_) => CredentialFieldType::Boolean,
            Value::Array(_) => CredentialFieldType::MultilineText,
            _ => {
                return Err(usage(format!(
                    "unsupported value shape for field '{key}'; use a string, number, boolean, or array"
                )));
            }
        };
        fields.push(crate::modules::credential::service::CustomFieldInput {
            key: key.clone(),
            label: key.clone(),
            description: None,
            field_type,
            required: true,
            repeatable: false,
            sensitive: None,
            validation: crate::modules::credential::domain::ValidationConstraints::default(),
            value: Some(field_value_from_json(field_type, false, &entry)?),
        });
    }
    Ok(fields)
}

/// Parses a `--values-stdin` patch object for edits: `"key": value` or
/// `"key": {"action": "clear"}`.
pub(crate) fn field_updates_from_json(
    details: &CredentialDetails,
    raw: &str,
) -> Result<Vec<crate::modules::credential::service::FieldValueUpdate>, AppError> {
    let value: Value = serde_json::from_str(raw)
        .map_err(|_| usage("the --values-stdin frame is not valid JSON"))?;
    let Value::Object(map) = value else {
        return Err(usage("the --values-stdin frame must be a JSON object"));
    };
    let mut updates = Vec::with_capacity(map.len());
    for (key, entry) in map {
        let Some(field) = details
            .fields
            .iter()
            .find(|field| field.key.as_str() == key)
        else {
            return Err(usage(format!("unknown field key '{key}'")));
        };
        let update = if let Value::Object(inner) = &entry
            && inner.get("action").and_then(Value::as_str) == Some("clear")
        {
            MaskedUpdate::Clear
        } else {
            MaskedUpdate::Replace(field_value_from_json(
                field.field_type,
                field.sensitive,
                &entry,
            )?)
        };
        updates.push(crate::modules::credential::service::FieldValueUpdate {
            key: key.clone(),
            value: update,
        });
    }
    Ok(updates)
}

/// One simple stdin value frame mapped to a template field type.
pub(crate) fn field_value_from_frame(
    field_type: CredentialFieldType,
    sensitive: bool,
    text: &str,
) -> FieldValueInput {
    match field_type {
        CredentialFieldType::Number => text
            .parse::<f64>()
            .ok()
            .filter(|value| value.is_finite())
            .map(FieldValueInput::Number)
            .unwrap_or(FieldValueInput::Text(text.to_owned())),
        CredentialFieldType::Boolean => match text.trim() {
            "true" => FieldValueInput::Boolean(true),
            "false" => FieldValueInput::Boolean(false),
            _ => FieldValueInput::Text(text.to_owned()),
        },
        _ => {
            if sensitive {
                FieldValueInput::Secret(SecretString::new(text.to_owned()))
            } else {
                FieldValueInput::Text(text.to_owned())
            }
        }
    }
}

/// Parses a `--type` spelling into the closed field-type enum.
pub(crate) fn parse_field_type(raw: &str) -> Result<CredentialFieldType, AppError> {
    CredentialFieldType::from_legacy_wire_name(raw).ok_or_else(|| {
        usage(format!(
            "unknown field type '{raw}'; supported types: {}",
            CredentialFieldType::ALL
                .iter()
                .map(|kind| kind.legacy_wire_name())
                .collect::<Vec<_>>()
                .join(", ")
        ))
    })
}

/// Serializes secret-free access status.
pub(crate) fn status_json(status: &AccessStatus, vault_count: Option<usize>) -> Value {
    let mut object = Map::new();
    object.insert("locked".to_owned(), json!(status.locked));
    object.insert("profileId".to_owned(), json!(status.profile_id));
    object.insert("databaseId".to_owned(), json!(status.database_id));
    object.insert("vaultId".to_owned(), json!(status.vault_id));
    if let Some(count) = vault_count {
        object.insert("vaultCount".to_owned(), json!(count));
    }
    Value::Object(object)
}

/// Interactive confirmation; non-interactive callers must have passed a
/// confirm flag before reaching here.
pub(crate) fn confirm_interactive(prompt: &str) -> Result<bool, AppError> {
    if !(std::io::stdin().is_terminal() && std::io::stderr().is_terminal()) {
        return Err(AppError::new(
            ErrorCode::ConfirmationRequired,
            "explicit confirmation is required (pass --yes or --confirm)",
        ));
    }
    dialoguer::Confirm::new()
        .with_prompt(prompt.to_owned())
        .default(false)
        .interact()
        .map_err(|_| AppError::new(ErrorCode::ConfirmationRequired, "confirmation failed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_type_parsing_accepts_wire_names() {
        assert_eq!(
            parse_field_type("password").ok(),
            Some(CredentialFieldType::Password)
        );
        assert!(parse_field_type("nope").is_err());
    }

    #[test]
    fn json_scalar_maps_to_sensitivity() {
        let sensitive =
            field_value_from_json(CredentialFieldType::Password, true, &json!("s3cr3t"))
                .expect("secret value");
        assert!(matches!(sensitive, FieldValueInput::Secret(_)));
        let public = field_value_from_json(CredentialFieldType::Username, false, &json!("alice"))
            .expect("text value");
        assert!(matches!(public, FieldValueInput::Text(_)));
        let number = field_value_from_json(CredentialFieldType::Number, false, &json!(42))
            .expect("number value");
        assert!(matches!(number, FieldValueInput::Number(_)));
    }

    #[test]
    fn json_array_maps_to_recovery_codes() {
        let value =
            field_value_from_json(CredentialFieldType::RecoveryCodes, true, &json!(["a", "b"]))
                .expect("recovery codes");
        assert!(matches!(value, FieldValueInput::RecoveryCodes(codes) if codes.len() == 2));
    }

    #[test]
    fn json_object_maps_to_environment_map() {
        let value = field_value_from_json(
            CredentialFieldType::EnvironmentMap,
            false,
            &json!({"A": "1", "B": {"value": "2", "sensitive": false}}),
        )
        .expect("environment map");
        assert!(matches!(value, FieldValueInput::EnvironmentMap(entries) if entries.len() == 2));
    }

    #[test]
    fn credential_error_maps_exit_classes() {
        assert_eq!(
            credential_error(CredentialError::NotFound).code(),
            ErrorCode::CredentialMissing
        );
        assert_eq!(
            credential_error(CredentialError::Authentication).code(),
            ErrorCode::AuthenticationFailed
        );
        assert_eq!(
            credential_error(CredentialError::Unsupported).code(),
            ErrorCode::UnclassifiedFailure
        );
    }
}
