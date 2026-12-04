//! Thin Tauri adapters for owner/share key lifecycle operations.
//!
//! The commands in this module do not implement key policy or cryptography.
//! They enforce transport bounds and explicit interface consent flags, then
//! invoke the shared `KeyService` on blocking workers because passphrase key
//! derivation is intentionally expensive. Responses are receipts and metadata
//! only; portable keys, passphrases, root keys, and database keys are never
//! serialized or emitted.

use serde::Deserialize;
use tauri::State;

use crate::security::secrets::SecretString;

use super::credential::bounded;
use super::security::{
    DesktopKeySecurityState, KeyContextTransport, KeyOperationReceiptOut, KeyStatusOut,
    KeyVerificationOut, confirmation_required, key_error, validate_secret_transport,
};
use super::tauri::{IpcError, deserialize_secret_string, internal};

const MAX_DESTINATION_BYTES: usize = 4096;

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct KeyStatusRequest {
    #[serde(default)]
    context: KeyContextTransport,
}

#[tauri::command]
pub(crate) async fn key_status(
    state: State<'_, DesktopKeySecurityState>,
    request: Option<KeyStatusRequest>,
) -> Result<KeyStatusOut, IpcError> {
    let context = request.unwrap_or_default().context.into_service()?;
    let service = state.key.clone();
    tauri::async_runtime::spawn_blocking(move || {
        service
            .status(&context)
            .map_err(key_error)
            .map(|status| KeyStatusOut::from(&status))
    })
    .await
    .map_err(|_| internal("key status task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct KeyVerifyRequest {
    #[serde(default)]
    context: KeyContextTransport,
    #[serde(deserialize_with = "deserialize_secret_string")]
    passphrase: SecretString,
}

#[tauri::command]
pub(crate) async fn key_verify(
    state: State<'_, DesktopKeySecurityState>,
    request: KeyVerifyRequest,
) -> Result<KeyVerificationOut, IpcError> {
    validate_secret_transport(&request.passphrase, "key-file passphrase")?;
    let context = request.context.into_service()?;
    let passphrase = request.passphrase;
    let service = state.key.clone();
    tauri::async_runtime::spawn_blocking(move || {
        service
            .verify(&context, &passphrase)
            .map_err(key_error)
            .map(|verification| KeyVerificationOut::from(&verification))
    })
    .await
    .map_err(|_| internal("key verification task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct KeyChangePassphraseRequest {
    #[serde(default)]
    context: KeyContextTransport,
    #[serde(deserialize_with = "deserialize_secret_string")]
    current_passphrase: SecretString,
    #[serde(deserialize_with = "deserialize_secret_string")]
    new_passphrase: SecretString,
    #[serde(deserialize_with = "deserialize_secret_string")]
    new_passphrase_confirmation: SecretString,
    #[serde(default)]
    confirm_rewrap: bool,
}

#[tauri::command]
pub(crate) async fn key_change_passphrase(
    state: State<'_, DesktopKeySecurityState>,
    request: KeyChangePassphraseRequest,
) -> Result<KeyOperationReceiptOut, IpcError> {
    if !request.confirm_rewrap {
        return Err(confirmation_required(
            "explicit passphrase-rewrap confirmation is required",
        ));
    }
    validate_secret_transport(&request.current_passphrase, "current passphrase")?;
    validate_secret_transport(&request.new_passphrase, "new passphrase")?;
    validate_secret_transport(
        &request.new_passphrase_confirmation,
        "new passphrase confirmation",
    )?;
    let context = request.context.into_service()?;
    let service = state.key.clone();
    tauri::async_runtime::spawn_blocking(move || {
        service
            .change_passphrase(
                &context,
                &request.current_passphrase,
                &request.new_passphrase,
                &request.new_passphrase_confirmation,
            )
            .map_err(key_error)
            .map(|receipt| KeyOperationReceiptOut::from(&receipt))
    })
    .await
    .map_err(|_| internal("passphrase change task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct KeyCopyProtectedRequest {
    #[serde(default)]
    context: KeyContextTransport,
    #[serde(deserialize_with = "deserialize_secret_string")]
    current_passphrase: SecretString,
    destination: String,
    #[serde(deserialize_with = "deserialize_secret_string")]
    destination_passphrase: SecretString,
    #[serde(deserialize_with = "deserialize_secret_string")]
    destination_passphrase_confirmation: SecretString,
    #[serde(default)]
    overwrite: bool,
    #[serde(default)]
    confirm_same_authority: bool,
    #[serde(default)]
    confirm_overwrite: bool,
}

#[tauri::command]
pub(crate) async fn key_copy_protected(
    state: State<'_, DesktopKeySecurityState>,
    request: KeyCopyProtectedRequest,
) -> Result<KeyOperationReceiptOut, IpcError> {
    if !request.confirm_same_authority {
        return Err(confirmation_required(
            "explicit same-authority copy confirmation is required",
        ));
    }
    if request.overwrite && !request.confirm_overwrite {
        return Err(confirmation_required(
            "explicit overwrite confirmation is required",
        ));
    }
    bounded(
        &request.destination,
        MAX_DESTINATION_BYTES,
        "destination key file",
    )?;
    validate_secret_transport(&request.current_passphrase, "current passphrase")?;
    validate_secret_transport(&request.destination_passphrase, "destination passphrase")?;
    validate_secret_transport(
        &request.destination_passphrase_confirmation,
        "destination passphrase confirmation",
    )?;
    let context = request.context.into_service()?;
    let destination = request.destination;
    let overwrite = request.overwrite;
    let service = state.key.clone();
    tauri::async_runtime::spawn_blocking(move || {
        service
            .copy_protected_key(
                &context,
                &request.current_passphrase,
                &destination,
                &request.destination_passphrase,
                &request.destination_passphrase_confirmation,
                overwrite,
            )
            .map_err(key_error)
            .map(|receipt| KeyOperationReceiptOut::from(&receipt))
    })
    .await
    .map_err(|_| internal("protected key copy task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct KeyCreateShareRequest {
    #[serde(default)]
    context: KeyContextTransport,
    #[serde(deserialize_with = "deserialize_secret_string")]
    current_passphrase: SecretString,
    destination: String,
    #[serde(deserialize_with = "deserialize_secret_string")]
    share_passphrase: SecretString,
    #[serde(deserialize_with = "deserialize_secret_string")]
    share_passphrase_confirmation: SecretString,
    #[serde(default)]
    confirm_whole_database_access: bool,
}

#[tauri::command]
pub(crate) async fn key_create_share(
    state: State<'_, DesktopKeySecurityState>,
    request: KeyCreateShareRequest,
) -> Result<KeyOperationReceiptOut, IpcError> {
    if !request.confirm_whole_database_access {
        return Err(confirmation_required(
            "explicit whole-database access confirmation is required",
        ));
    }
    bounded(
        &request.destination,
        MAX_DESTINATION_BYTES,
        "share-key destination",
    )?;
    validate_secret_transport(&request.current_passphrase, "owner key passphrase")?;
    validate_secret_transport(&request.share_passphrase, "share-key passphrase")?;
    validate_secret_transport(
        &request.share_passphrase_confirmation,
        "share-key passphrase confirmation",
    )?;
    let context = request.context.into_service()?;
    let destination = request.destination;
    let service = state.key.clone();
    tauri::async_runtime::spawn_blocking(move || {
        service
            .create_share_key(
                &context,
                &request.current_passphrase,
                &destination,
                &request.share_passphrase,
                &request.share_passphrase_confirmation,
            )
            .map_err(key_error)
            .map(|receipt| KeyOperationReceiptOut::from(&receipt))
    })
    .await
    .map_err(|_| internal("share-key creation task failed"))?
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct KeyResetPassphraseRequest {
    #[serde(default)]
    context: KeyContextTransport,
    recovery_file: String,
    #[serde(deserialize_with = "deserialize_secret_string")]
    recovery_passphrase: SecretString,
    #[serde(deserialize_with = "deserialize_secret_string")]
    new_passphrase: SecretString,
    #[serde(deserialize_with = "deserialize_secret_string")]
    new_passphrase_confirmation: SecretString,
    #[serde(default)]
    confirm_owner_replacement: bool,
}

#[tauri::command]
pub(crate) async fn key_recovery_reset(
    state: State<'_, DesktopKeySecurityState>,
    request: KeyResetPassphraseRequest,
) -> Result<KeyOperationReceiptOut, IpcError> {
    if !request.confirm_owner_replacement {
        return Err(confirmation_required(
            "explicit owner-key replacement confirmation is required",
        ));
    }
    bounded(
        &request.recovery_file,
        MAX_DESTINATION_BYTES,
        "recovery kit file",
    )?;
    validate_secret_transport(&request.recovery_passphrase, "recovery passphrase")?;
    validate_secret_transport(&request.new_passphrase, "new passphrase")?;
    validate_secret_transport(
        &request.new_passphrase_confirmation,
        "new passphrase confirmation",
    )?;
    let context = request.context.into_service()?;
    let service = state.key.clone();
    tauri::async_runtime::spawn_blocking(move || {
        service
            .reset_passphrase_with_recovery(
                &context,
                &request.recovery_file,
                &request.recovery_passphrase,
                &request.new_passphrase,
                &request.new_passphrase_confirmation,
            )
            .map_err(key_error)
            .map(|receipt| KeyOperationReceiptOut::from(&receipt))
    })
    .await
    .map_err(|_| internal("recovery-authenticated passphrase reset task failed"))?
}

#[cfg(test)]
mod tests {
    use super::{KeyCopyProtectedRequest, KeyCreateShareRequest};

    #[test]
    fn confirmation_flags_default_to_false_and_unknown_fields_are_rejected() {
        let copy: KeyCopyProtectedRequest = serde_json::from_str(
            r#"{
                "currentPassphrase":"current",
                "destination":"/tmp/copy.key",
                "destinationPassphrase":"destination",
                "destinationPassphraseConfirmation":"destination"
            }"#,
        )
        .expect("copy transport parses");
        assert!(!copy.confirm_same_authority);
        assert!(!copy.confirm_overwrite);
        assert!(
            serde_json::from_str::<KeyCreateShareRequest>(
                r#"{
                "currentPassphrase":"current",
                "destination":"/tmp/share.key",
                "sharePassphrase":"share",
                "sharePassphraseConfirmation":"share",
                "unexpected":true
            }"#,
            )
            .is_err()
        );
    }

    #[test]
    fn invalid_confirmation_boolean_is_a_transport_error() {
        let error = serde_json::from_str::<KeyCreateShareRequest>(
            r#"{
                "currentPassphrase":"current",
                "destination":"/tmp/share.key",
                "sharePassphrase":"share",
                "sharePassphraseConfirmation":"share",
                "confirmWholeDatabaseAccess":"yes"
            }"#,
        );
        assert!(error.is_err());
    }
}
