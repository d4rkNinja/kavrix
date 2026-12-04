//! Output mapping for `kavrix init`.
//!
//! Dynamic values are sanitized at this interface boundary even though the
//! onboarding service is also required to return redacted output.

use serde_json::json;

use crate::commands::init::backend::{
    InitializationResult, InstallationState, OnboardingStatus, ProgressEvent,
};
use crate::core::errors::AppError;
use crate::presentation::terminal::sanitize_control_text;
use crate::shared::serialization::canonical_json;

/// Sanitizes one dynamic value for single-line human or JSON output.
pub(crate) fn sanitize_inline(value: &str) -> String {
    sanitize_control_text(value).replace('\n', "\\u000a")
}

/// Builds the compact machine-readable success document defined by the
/// onboarding contract.
pub(crate) fn machine_result_json(result: &InitializationResult) -> Result<String, AppError> {
    let verification = &result.verification;
    let value = json!({
        "status": "completed",
        "profileId": sanitize_inline(&result.profile_id),
        "databaseId": sanitize_inline(&result.database_id),
        "vaultId": sanitize_inline(&result.vault_id),
        "storageType": result.storage_type.as_str(),
        "storageLocation": sanitize_inline(&result.storage_location),
        "keyFile": sanitize_inline(&result.key_file),
        "recoveryFile": sanitize_inline(&result.recovery_file),
        "recoveryReady": result.recovery_ready,
        "verification": {
            "keyFileAuthenticated": verification.key_file_authenticated,
            "datastoreReadbackAuthenticated": verification.datastore_readback_authenticated,
            "recoveryKitAuthenticated": verification.recovery_kit_authenticated,
            "profileSelected": verification.profile_selected,
        }
    });
    canonical_json(&value).map_err(|_| AppError::internal("Failed to serialize onboarding result."))
}

/// Formats one real backend progress event. No synthetic events are created.
pub(crate) fn progress_line(event: &ProgressEvent) -> String {
    format!(
        "[{}/{}] {}: {}",
        event.stage_index,
        event.stage_count,
        sanitize_inline(&event.stage),
        sanitize_inline(&event.message)
    )
}

/// Human completion text written to the interactive diagnostic stream.
pub(crate) fn completion_lines(result: &InitializationResult) -> Vec<String> {
    vec![
        String::new(),
        "SETUP COMPLETE".to_owned(),
        String::new(),
        format!(
            "[OK] {} storage initialized: {}",
            result.storage_type.as_str(),
            sanitize_inline(&result.storage_location)
        ),
        format!(
            "[OK] First vault created: {} ({})",
            sanitize_inline(&result.vault_id),
            if result.recovery_ready {
                "recovery verified"
            } else {
                "recovery not verified"
            }
        ),
        format!(
            "[OK] Profile selected: {}",
            sanitize_inline(&result.profile_id)
        ),
        format!("[OK] Owner key: {}", sanitize_inline(&result.key_file)),
        format!(
            "[OK] Recovery kit: {}",
            sanitize_inline(&result.recovery_file)
        ),
        String::new(),
        "Keep the owner key and recovery kit in separate secure locations.".to_owned(),
        "Kavrix cannot recover the vault if all unlock and recovery material is lost.".to_owned(),
    ]
}

/// Human explanation for an existing or incomplete installation.
pub(crate) fn installation_status_lines(status: &OnboardingStatus) -> Vec<String> {
    let heading = match status.state {
        InstallationState::NotConfigured => "ONBOARDING STATUS",
        InstallationState::Configured => "EXISTING INSTALLATION",
        InstallationState::Incomplete => "INCOMPLETE INSTALLATION",
    };
    let mut lines = vec![String::new(), heading.to_owned(), String::new()];
    if !status.message.is_empty() {
        lines.push(sanitize_inline(&status.message));
    }
    for guidance in &status.guidance {
        lines.push(format!("- {}", sanitize_inline(guidance)));
    }
    lines
}

/// Minimal terminal styling. ANSI is emitted only when the caller explicitly
/// determined that this interactive terminal permits it.
pub(crate) fn heading(text: &str, color_enabled: bool) -> String {
    if color_enabled {
        format!("\u{1b}[1m{}\u{1b}[0m", sanitize_inline(text))
    } else {
        sanitize_inline(text)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        completion_lines, heading, installation_status_lines, machine_result_json, progress_line,
        sanitize_inline,
    };
    use crate::commands::init::backend::{
        InitializationResult, InitializationVerification, InstallationState, OnboardingStatus,
        ProgressEvent,
    };
    use crate::commands::init::model::StorageKind;

    fn result() -> InitializationResult {
        InitializationResult {
            profile_id: "default".to_owned(),
            database_id: "db\u{1b}".to_owned(),
            vault_id: "vault".to_owned(),
            storage_type: StorageKind::Local,
            storage_location: "target/kavrix-test-tmp/store.vault".to_owned(),
            key_file: "target/kavrix-test-tmp/key".to_owned(),
            recovery_file: "target/kavrix-test-tmp/recovery".to_owned(),
            recovery_ready: true,
            verification: InitializationVerification {
                key_file_authenticated: true,
                datastore_readback_authenticated: true,
                recovery_kit_authenticated: true,
                profile_selected: true,
            },
        }
    }

    #[test]
    fn json_has_contract_shape_and_no_literal_escape_control() {
        let json = machine_result_json(&result()).expect("serialize");
        assert!(json.contains("\"status\":\"completed\""));
        assert!(json.contains("\"recoveryReady\":true"));
        assert!(json.contains("\\u001b"));
        assert!(!json.contains('\u{1b}'));
    }

    #[test]
    fn inline_sanitization_escapes_newline_and_c1() {
        let sanitized = sanitize_inline("a\nb\u{85}");
        assert_eq!(sanitized, "a\\u000ab\\u0085");
    }

    #[test]
    fn progress_line_uses_only_backend_event() {
        let line = progress_line(&ProgressEvent {
            stage: "creating-vault".to_owned(),
            stage_index: 6,
            stage_count: 10,
            message: "Creating vault".to_owned(),
        });
        assert_eq!(line, "[6/10] creating-vault: Creating vault");
    }

    #[test]
    fn completion_does_not_claim_unverified_recovery() {
        let mut incomplete = result();
        incomplete.recovery_ready = false;
        let text = completion_lines(&incomplete).join("\n");
        assert!(text.contains("recovery not verified"));
        assert!(!text.contains("recovery verified\""));
    }

    #[test]
    fn installation_status_includes_sanitized_guidance() {
        let lines = installation_status_lines(&OnboardingStatus {
            state: InstallationState::Configured,
            message: "Already configured\n".to_owned(),
            guidance: vec!["Use the existing profile\u{1b}".to_owned()],
            retry_safe: false,
        });
        let text = lines.join("\n");
        assert!(text.contains("EXISTING INSTALLATION"));
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn color_is_opt_in_only() {
        assert_eq!(heading("STEP", false), "STEP");
        assert!(heading("STEP", true).contains('\u{1b}'));
    }
}
