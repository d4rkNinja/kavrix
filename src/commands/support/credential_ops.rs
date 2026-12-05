//! Shared leaf-operation adapters for credential routes.
//!
//! Each `run_*` function is the single handler body for every CLI route that
//! maps to the same [`CredentialService`] operation (for example `kavrix ls`,
//! `kavrix list`, and `kavrix credential list`). They only collect interface
//! input, invoke the service, map typed errors, and format output.

use std::fmt::Write as _;
use std::io::IsTerminal;

use clap::ArgMatches;
use serde_json::json;

use super::credential::{
    self, confirm_interactive, credential_error, details_for, details_json, details_text, explicit,
    field_updates_from_json, field_value_from_frame, field_value_from_json, flag, has_arg,
    json_outcome, json_requested, name_reference, parse_field_type, primary_secret_key, reveal,
    status_json, structured_reference, summary_json, summary_text, template_values_from_json,
    text_outcome, unlock, unlocked_service,
};
use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::AppError;
use crate::modules::credential::domain::{
    CredentialSort, MaskedUpdate, SortDirection, TagMatch, ValidationConstraints,
};
use crate::modules::credential::history::{
    HistoryListRequest, HistoryRestoreRequest, HistoryVersionMetadata, HistoryVersionRequest,
};
use crate::modules::credential::service::{
    AddFieldRequest, CopyFieldRequest, CreateCredentialRequest, CredentialReference,
    CredentialTemplateDetail, CustomFieldInput, DuplicateCredentialRequest, ListCredentialsRequest,
    RemoveCredentialRequest, RemoveFieldRequest, RenameCredentialRequest, TemplateDraftRequest,
    TemplateValueInput, UpdateCredentialRequest, UpdateCustomFieldLabelRequest, UpdateFieldRequest,
};
const KNOWN_DEFINITION_KEYS: &[&str] = &[
    "templateId",
    "template",
    "name",
    "description",
    "tags",
    "expiresAt",
    "values",
    "customFields",
];

fn usage(message: impl Into<String>) -> AppError {
    AppError::usage(message)
}

fn positional<'a>(matches: &'a ArgMatches, ids: &[&str]) -> Option<&'a str> {
    ids.iter()
        .find(|id| has_arg(matches, id))
        .and_then(|id| matches.get_one::<String>(id).map(String::as_str))
}

fn vault_opt(matches: &ArgMatches) -> Option<String> {
    explicit(matches, "vault")
}

fn count_command_frames(matches: &ArgMatches, ids: &[&str]) -> usize {
    ids.iter().filter(|id| flag(matches, id)).count()
}

/// `kavrix ls [pattern]`, `kavrix list [pattern]`, `kavrix credential list`,
/// `kavrix item list` (with `template_id` filter).
pub(crate) fn run_list(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
    template_id: Option<String>,
) -> Result<CommandOutcome, AppError> {
    let service = unlocked_service(matches, context)?;
    let limit = explicit(matches, "limit")
        .and_then(|raw| raw.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 100);
    let query = positional(matches, &["pattern", "query"]).map(str::to_owned);
    let page = service
        .list_credentials(&ListCredentialsRequest {
            vault_id: vault_opt(matches),
            case_sensitive: flag(matches, "case-sensitive"),
            query,
            template_id,
            tags: if has_arg(matches, "tag") {
                matches
                    .get_many::<String>("tag")
                    .map(|values| values.cloned().collect())
                    .unwrap_or_default()
            } else {
                Vec::new()
            },
            tag_match: if flag(matches, "match-any") {
                TagMatch::Any
            } else {
                TagMatch::All
            },
            without_tags: flag(matches, "without-tags"),
            folder: explicit(matches, "folder"),
            unfiled: flag(matches, "unfiled"),
            include_descendants: flag(matches, "include-descendants"),
            include_removed: flag(matches, "include-removed"),
            sort: match explicit(matches, "sort").as_deref() {
                None | Some("name") => CredentialSort::Name,
                Some("template" | "type") => CredentialSort::Template,
                Some("created" | "createdAt") => CredentialSort::CreatedAt,
                Some("updated" | "updatedAt") => CredentialSort::UpdatedAt,
                Some(_) => return Err(usage("sort must be name, template, created, or updated")),
            },
            direction: if flag(matches, "desc") {
                SortDirection::Descending
            } else {
                SortDirection::Ascending
            },
            offset: 0,
            limit,
        })
        .map_err(credential_error)?;
    // Case-insensitive matching is the default, so --ignore-case needs no
    // extra handling; --case-sensitive is carried into the list request.
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({
            "items": page.items.iter().map(summary_json).collect::<Vec<_>>(),
            "total": page.total,
            "offset": page.offset,
            "limit": page.limit,
        }))
    } else {
        Ok(text_outcome(summary_text(&page.items)))
    }
}

/// `kavrix get <name>` / `kavrix credential show <name>` / `kavrix item show`.
pub(crate) fn run_show(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
    reference: &CredentialReference,
) -> Result<CommandOutcome, AppError> {
    let service = unlocked_service(matches, context)?;
    let details = details_for(&service, matches, reference)?;
    if flag(matches, "reveal") || flag(matches, "reveal-base64") {
        let key = match explicit(matches, "key") {
            Some(key) => key,
            None => primary_secret_key(&details)?,
        };
        return reveal(
            &service,
            matches,
            reference,
            &key,
            flag(matches, "reveal-base64"),
        );
    }
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&details_json(&details))
    } else {
        Ok(text_outcome(details_text(&details)))
    }
}

/// `kavrix has <name>`.
pub(crate) fn run_has(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let name = positional(matches, &["name"])
        .ok_or_else(|| usage("a credential name is required"))?
        .to_owned();
    let service = unlocked_service(matches, context)?;
    let matches_found = service
        .duplicate_name_report(vault_opt(matches).as_deref(), &name)
        .map_err(credential_error)?;
    let exists = !matches_found.is_empty();
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({"exists": exists}))
    } else {
        Ok(text_outcome(if exists { "true" } else { "false" }))
    }
}

/// `kavrix mv` / `kavrix credential rename` / `kavrix item rename`.
pub(crate) fn run_rename(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
    reference: CredentialReference,
    new_name: &str,
) -> Result<CommandOutcome, AppError> {
    let service = unlocked_service(matches, context)?;
    let details = details_for(&service, matches, &reference)?;
    let receipt = service
        .rename_credential(RenameCredentialRequest {
            vault_id: vault_opt(matches),
            reference,
            expected_revision: details.revision,
            new_name: new_name.to_owned(),
        })
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({
            "id": receipt.credential_id,
            "revision": receipt.credential_revision,
            "vaultRevision": receipt.vault_revision,
        }))
    } else {
        Ok(text_outcome(format!(
            "Renamed to {}.",
            crate::presentation::terminal::sanitize_control_text(new_name)
        )))
    }
}

/// `kavrix rm` / `kavrix remove` / `kavrix credential remove` /
/// `kavrix item remove`.
pub(crate) fn run_remove(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
    reference: CredentialReference,
    name: &str,
) -> Result<CommandOutcome, AppError> {
    let confirmed_flag = flag(matches, "yes") || flag(matches, "confirm");
    if !confirmed_flag {
        let prompt = format!(
            "Remove credential '{}'?",
            crate::presentation::terminal::sanitize_control_text(name)
        );
        if !confirm_interactive(&prompt)? {
            return Err(AppError::new(
                crate::core::errors::ErrorCode::ConfirmationRequired,
                "removal was declined",
            ));
        }
    }
    let service = unlocked_service(matches, context)?;
    let details = details_for(&service, matches, &reference)?;
    let receipt = service
        .remove_credential(&RemoveCredentialRequest {
            vault_id: vault_opt(matches),
            reference,
            expected_revision: details.revision,
            confirmation_name: details.name.clone(),
        })
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({
            "id": receipt.credential_id,
            "removed": true,
            "vaultRevision": receipt.vault_revision,
        }))
    } else {
        Ok(text_outcome(format!(
            "Removed {}.",
            crate::presentation::terminal::sanitize_control_text(&details.name)
        )))
    }
}

/// `kavrix view` — secret-free status plus a compact credential list.
pub(crate) fn run_view(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let service = unlocked_service(matches, context)?;
    let status = service.status().map_err(credential_error)?;
    let page = service
        .list_credentials(&ListCredentialsRequest {
            vault_id: vault_opt(matches),
            case_sensitive: false,
            query: None,
            template_id: None,
            tags: if has_arg(matches, "tag") {
                matches
                    .get_many::<String>("tag")
                    .map(|values| values.cloned().collect())
                    .unwrap_or_default()
            } else {
                Vec::new()
            },
            tag_match: if flag(matches, "match-any") {
                TagMatch::Any
            } else {
                TagMatch::All
            },
            without_tags: flag(matches, "without-tags"),
            folder: explicit(matches, "folder"),
            unfiled: flag(matches, "unfiled"),
            include_descendants: flag(matches, "include-descendants"),
            include_removed: false,
            sort: CredentialSort::Name,
            direction: SortDirection::Ascending,
            offset: 0,
            limit: 20,
        })
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({
            "status": status_json(&status, None),
            "credentials": page.items.iter().map(summary_json).collect::<Vec<_>>(),
            "total": page.total,
        }))
    } else {
        let mut output = String::new();
        let _ = writeln!(
            output,
            "Profile: {}\nDatabase: {}\nVault: {}\nCredentials: {}",
            status.profile_id.unwrap_or_default(),
            status.database_id.unwrap_or_default(),
            status.vault_id.unwrap_or_default(),
            page.total,
        );
        output.push_str(&summary_text(&page.items));
        Ok(text_outcome(output))
    }
}

/// `kavrix vault list`.
#[allow(dead_code)]
pub(crate) fn run_vault_list(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let service = unlocked_service(matches, context)?;
    let vaults = service.list_vaults().map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({
            "vaults": vaults
                .iter()
                .map(|vault| json!({
                    "id": vault.id,
                    "databaseId": vault.database_id,
                    "createdAt": vault.created_at,
                }))
                .collect::<Vec<_>>(),
        }))
    } else {
        let mut output = String::new();
        for vault in &vaults {
            let _ = writeln!(output, "{} ({})", vault.id, vault.created_at);
        }
        Ok(text_outcome(output))
    }
}

/// `kavrix vault status`.
#[allow(dead_code)]
pub(crate) fn run_vault_status(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let service = unlocked_service(matches, context)?;
    let status = service.status().map_err(credential_error)?;
    let vault_count = service.list_vaults().map_err(credential_error)?.len();
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&status_json(&status, Some(vault_count)))
    } else {
        Ok(text_outcome(format!(
            "Profile: {}\nDatabase: {}\nVault: {}\nVaults: {}\n",
            status.profile_id.unwrap_or_default(),
            status.database_id.unwrap_or_default(),
            status.vault_id.unwrap_or_default(),
            vault_count,
        )))
    }
}

/// `kavrix credential duplicate` (requires `--authorized`).
pub(crate) fn run_duplicate(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let name = positional(matches, &["name"])
        .ok_or_else(|| usage("a credential name is required"))?
        .to_owned();
    let new_name = positional(matches, &["new-name", "new_name"])
        .ok_or_else(|| usage("a new credential name is required"))?
        .to_owned();
    let service = unlocked_service(matches, context)?;
    let receipt = service
        .duplicate_credential(&DuplicateCredentialRequest {
            vault_id: vault_opt(matches),
            reference: name_reference(&name, explicit(matches, "id")),
            new_name,
            explicitly_authorized: flag(matches, "authorized"),
        })
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({
            "id": receipt.credential_id,
            "revision": receipt.credential_revision,
            "vaultRevision": receipt.vault_revision,
        }))
    } else {
        Ok(text_outcome("Duplicated."))
    }
}

/// `kavrix credential field list <name>` / `kavrix field list`.
pub(crate) fn run_field_list(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
    reference: &CredentialReference,
) -> Result<CommandOutcome, AppError> {
    let service = unlocked_service(matches, context)?;
    let details = details_for(&service, matches, reference)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&details_json(&details))
    } else {
        let mut output = String::new();
        for field in &details.fields {
            let _ = writeln!(
                output,
                "{}\t{}\t{}\t{}",
                field.key.as_str(),
                field.field_type.legacy_wire_name(),
                if field.sensitive {
                    "sensitive"
                } else {
                    "public"
                },
                match field.value_state {
                    crate::modules::credential::domain::FieldValueState::Present { .. } =>
                        "present",
                    crate::modules::credential::domain::FieldValueState::Empty => "empty",
                    crate::modules::credential::domain::FieldValueState::Missing => "missing",
                    crate::modules::credential::domain::FieldValueState::Inapplicable =>
                        "inapplicable",
                    crate::modules::credential::domain::FieldValueState::Unreadable => "unreadable",
                },
            );
        }
        Ok(text_outcome(output))
    }
}

/// `kavrix credential field get` / `kavrix field get`.
pub(crate) fn run_field_get(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
    reference: CredentialReference,
) -> Result<CommandOutcome, AppError> {
    let key = positional(matches, &["key", "name"])
        .map(str::to_owned)
        .or_else(|| explicit(matches, "key"))
        .ok_or_else(|| usage("a field key is required"))?;
    if flag(matches, "copy") {
        let service = unlocked_service(matches, context)?;
        // Clipboard exposure of a sensitive or confirm-policy field requires an
        // explicit operator confirmation distinct from the copy request itself,
        // matching the TUI/desktop interaction contract. The confirmation is
        // collected here in the adapter; the service re-enforces the policy.
        let details = details_for(&service, matches, &reference)?;
        let field = details
            .fields
            .iter()
            .find(|field| field.key.as_str() == key)
            .ok_or_else(|| {
                credential_error(crate::modules::credential::domain::CredentialError::NotFound)
            })?;
        let needs_confirmation = field.sensitive
            || field.copy_policy == crate::modules::credential::domain::CopyPolicy::Confirm;
        if needs_confirmation {
            let confirmed_flag = flag(matches, "yes") || flag(matches, "confirm");
            if !confirmed_flag {
                let prompt = format!(
                    "Copy sensitive field '{}' to the OS clipboard? Other applications may read it.",
                    crate::presentation::terminal::sanitize_control_text(&key)
                );
                if !confirm_interactive(&prompt)? {
                    return Err(AppError::new(
                        crate::core::errors::ErrorCode::ConfirmationRequired,
                        "clipboard copy was declined",
                    ));
                }
            }
        }
        service
            .copy_field(&CopyFieldRequest {
                vault_id: vault_opt(matches),
                reference,
                field_key: key,
                confirmed: true,
                auto_clear_seconds: None,
            })
            .map_err(credential_error)?;
        return Ok(text_outcome("Copied field value to the clipboard."));
    }
    if flag(matches, "reveal") || flag(matches, "reveal-base64") {
        let service = unlocked_service(matches, context)?;
        return reveal(
            &service,
            matches,
            &reference,
            &key,
            flag(matches, "reveal-base64"),
        );
    }
    let service = unlocked_service(matches, context)?;
    let details = details_for(&service, matches, &reference)?;
    let field = details
        .fields
        .iter()
        .find(|field| field.key.as_str() == key)
        .ok_or_else(|| {
            credential_error(crate::modules::credential::domain::CredentialError::NotFound)
        })?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({
            "id": field.id,
            "key": field.key.as_str(),
            "label": crate::presentation::terminal::sanitize_control_text(&field.label),
            "type": field.field_type.legacy_wire_name(),
            "sensitive": field.sensitive,
            "value": match field.value_state {
                crate::modules::credential::domain::FieldValueState::Missing =>
                    json!({"state": "missing"}),
                crate::modules::credential::domain::FieldValueState::Empty =>
                    json!({"state": "empty"}),
                crate::modules::credential::domain::FieldValueState::Inapplicable =>
                    json!({"state": "inapplicable"}),
                crate::modules::credential::domain::FieldValueState::Unreadable =>
                    json!({"state": "unreadable"}),
                crate::modules::credential::domain::FieldValueState::Present {
                    redacted,
                    element_count,
                } => json!({
                    "state": "present",
                    "redacted": redacted,
                    "elementCount": element_count,
                }),
            },
        }))
    } else {
        Ok(text_outcome(format!(
            "{} ({}): {}\n",
            field.key.as_str(),
            field.field_type.legacy_wire_name(),
            if field.sensitive {
                "redacted"
            } else {
                "stored"
            },
        )))
    }
}

/// Shared field-value update (`field set`, `credential field edit`).
///
/// `--label` performs a metadata-only relabel through
/// [`CredentialService::update_custom_field_label`]; it is mutually exclusive
/// with every value-mutation flag so one invocation performs one atomic change.
pub(crate) fn run_field_update(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
    reference: CredentialReference,
    field_key: &str,
) -> Result<CommandOutcome, AppError> {
    // Exactly one secret-input or clear action may be selected; mixing frames
    // would silently discard input the operator supplied. `--label` is itself
    // a mutation action, so it cannot be combined with any value-update flag.
    // The check runs before unlock so no protected stdin frame is consumed.
    let input_actions = ["clear", "value-stdin", "value-stdin-base64", "values-stdin"]
        .iter()
        .filter(|id| flag(matches, id))
        .count();
    if input_actions > 1 {
        return Err(usage(
            "--clear, --value-stdin, --value-stdin-base64, and --values-stdin are mutually exclusive",
        ));
    }
    if let Some(new_label) = explicit(matches, "label") {
        if input_actions > 0 {
            return Err(usage(
                "--label is mutually exclusive with --clear, --value-stdin, --value-stdin-base64, and --values-stdin",
            ));
        }
        let service = unlocked_service(matches, context)?;
        let details = details_for(&service, matches, &reference)?;
        let receipt = service
            .update_custom_field_label(&UpdateCustomFieldLabelRequest {
                vault_id: vault_opt(matches),
                reference,
                expected_revision: details.revision,
                field_key: field_key.to_owned(),
                new_label,
            })
            .map_err(credential_error)?;
        return mutation_outcome(matches, invocation, &receipt);
    }
    let frames_needed = count_command_frames(
        matches,
        &["value-stdin", "value-stdin-base64", "values-stdin"],
    );
    let (service, mut frames) = unlock(matches, context, frames_needed)?;
    let details = details_for(&service, matches, &reference)?;
    let value = if flag(matches, "clear") {
        MaskedUpdate::Clear
    } else if flag(matches, "value-stdin-base64") {
        let frame = frames
            .pop_front()
            .ok_or_else(|| usage("missing base64 value frame"))?;
        let field = details
            .fields
            .iter()
            .find(|field| field.key.as_str() == field_key)
            .ok_or_else(|| usage(format!("unknown field key '{field_key}'")))?;
        MaskedUpdate::Replace(field_value_from_frame(
            field.field_type,
            field.sensitive,
            &credential::decode_base64_frame(&frame)?,
        ))
    } else if flag(matches, "value-stdin") {
        let frame = frames
            .pop_front()
            .ok_or_else(|| usage("missing value frame"))?;
        let field = details
            .fields
            .iter()
            .find(|field| field.key.as_str() == field_key)
            .ok_or_else(|| usage(format!("unknown field key '{field_key}'")))?;
        MaskedUpdate::Replace(field_value_from_frame(
            field.field_type,
            field.sensitive,
            frame.expose_secret(),
        ))
    } else if flag(matches, "values-stdin") {
        let raw = frames
            .pop_front()
            .ok_or_else(|| usage("missing values frame"))?;
        let updates = field_updates_from_json(&details, raw.expose_secret())?;
        let receipt = service
            .update_credential(UpdateCredentialRequest {
                vault_id: vault_opt(matches),
                reference: reference.clone(),
                expected_revision: details.revision,
                name: MaskedUpdate::Keep,
                description: MaskedUpdate::Keep,
                tags: MaskedUpdate::Keep,
                expires_at: MaskedUpdate::Keep,
                rotation_interval_days: MaskedUpdate::Keep,
                field_updates: updates,
            })
            .map_err(credential_error)?;
        return mutation_outcome(matches, invocation, &receipt);
    } else {
        return Err(usage(
            "a new value requires --value-stdin, --value-stdin-base64, --values-stdin, or --clear; secrets are never accepted as arguments",
        ));
    };
    let receipt = service
        .update_field(UpdateFieldRequest {
            vault_id: vault_opt(matches),
            reference,
            expected_revision: details.revision,
            field_key: field_key.to_owned(),
            value,
        })
        .map_err(credential_error)?;
    mutation_outcome(matches, invocation, &receipt)
}

fn mutation_outcome(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    receipt: &crate::modules::credential::service::CredentialMutationReceipt,
) -> Result<CommandOutcome, AppError> {
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({
            "id": receipt.credential_id,
            "revision": receipt.credential_revision,
            "vaultRevision": receipt.vault_revision,
        }))
    } else {
        Ok(CommandOutcome::silent())
    }
}

/// `kavrix credential field add`.
pub(crate) fn run_field_add(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
    reference: CredentialReference,
) -> Result<CommandOutcome, AppError> {
    let key = explicit(matches, "key").ok_or_else(|| usage("--key is required"))?;
    let label = explicit(matches, "label").ok_or_else(|| usage("--label is required"))?;
    let field_type =
        parse_field_type(&explicit(matches, "type").ok_or_else(|| usage("--type is required"))?)?;
    let frames_needed = usize::from(flag(matches, "value-stdin"));
    let (service, mut frames) = unlock(matches, context, frames_needed)?;
    let details = details_for(&service, matches, &reference)?;
    let sensitive = if flag(matches, "no-sensitive") {
        Some(false)
    } else if flag(matches, "sensitive") {
        Some(true)
    } else {
        None
    };
    let value = if flag(matches, "value-stdin") {
        let frame = frames
            .pop_front()
            .ok_or_else(|| usage("missing value frame"))?;
        Some(field_value_from_frame(
            field_type,
            sensitive.unwrap_or_else(|| field_type.inherently_sensitive()),
            frame.expose_secret(),
        ))
    } else {
        None
    };
    let receipt = service
        .add_field(AddFieldRequest {
            vault_id: vault_opt(matches),
            reference,
            expected_revision: details.revision,
            field: CustomFieldInput {
                key,
                label,
                description: None,
                field_type,
                required: flag(matches, "required"),
                repeatable: false,
                sensitive,
                validation: ValidationConstraints::default(),
                value,
            },
        })
        .map_err(credential_error)?;
    mutation_outcome(matches, invocation, &receipt)
}

/// `kavrix credential field remove` / `kavrix field remove`.
pub(crate) fn run_field_remove(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
    reference: CredentialReference,
    field_key: &str,
) -> Result<CommandOutcome, AppError> {
    let confirmed_flag = flag(matches, "yes") || flag(matches, "confirm");
    if !confirmed_flag
        && !confirm_interactive(&format!(
            "Remove field '{}'?",
            crate::presentation::terminal::sanitize_control_text(field_key)
        ))?
    {
        return Err(AppError::new(
            crate::core::errors::ErrorCode::ConfirmationRequired,
            "removal was declined",
        ));
    }
    let service = unlocked_service(matches, context)?;
    let details = details_for(&service, matches, &reference)?;
    let receipt = service
        .remove_field(&RemoveFieldRequest {
            vault_id: vault_opt(matches),
            reference,
            expected_revision: details.revision,
            field_key: field_key.to_owned(),
            confirmed: true,
        })
        .map_err(credential_error)?;
    mutation_outcome(matches, invocation, &receipt)
}

/// `kavrix edit` / `kavrix credential edit`.
pub(crate) fn run_edit(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
    reference: CredentialReference,
) -> Result<CommandOutcome, AppError> {
    if flag(matches, "clear-description") && explicit(matches, "description").is_some() {
        return Err(usage(
            "--description and --clear-description are mutually exclusive",
        ));
    }
    if flag(matches, "clear-expires-at") && explicit(matches, "expires-at").is_some() {
        return Err(usage(
            "--expires-at and --clear-expires-at are mutually exclusive",
        ));
    }
    let frames_needed = usize::from(flag(matches, "values-stdin"));
    let (service, mut frames) = unlock(matches, context, frames_needed)?;
    let details = details_for(&service, matches, &reference)?;
    let description = if flag(matches, "clear-description") {
        MaskedUpdate::Clear
    } else {
        explicit(matches, "description")
            .map(MaskedUpdate::Replace)
            .unwrap_or_default()
    };
    let expires_at = if flag(matches, "clear-expires-at") {
        MaskedUpdate::Clear
    } else {
        explicit(matches, "expires-at")
            .map(MaskedUpdate::Replace)
            .unwrap_or_default()
    };
    let rotation = explicit(matches, "rotate-days")
        .and_then(|raw| raw.parse::<u32>().ok())
        .map(MaskedUpdate::Replace)
        .unwrap_or_default();
    let field_updates = if flag(matches, "values-stdin") {
        let raw = frames
            .pop_front()
            .ok_or_else(|| usage("missing values frame"))?;
        field_updates_from_json(&details, raw.expose_secret())?
    } else {
        Vec::new()
    };
    let receipt = service
        .update_credential(UpdateCredentialRequest {
            vault_id: vault_opt(matches),
            reference,
            expected_revision: details.revision,
            name: MaskedUpdate::Keep,
            description,
            tags: MaskedUpdate::Keep,
            expires_at,
            rotation_interval_days: rotation,
            field_updates,
        })
        .map_err(credential_error)?;
    mutation_outcome(matches, invocation, &receipt)
}

/// Collects template values interactively for the required template fields.
fn interactive_values(
    template: &CredentialTemplateDetail,
) -> Result<Vec<TemplateValueInput>, AppError> {
    let mut values = Vec::new();
    for field in &template.fields {
        let field_type =
            crate::modules::credential::domain::CredentialFieldType::from_legacy_wire_name(
                &field.field_type,
            )
            .ok_or_else(|| usage(format!("unsupported field type '{}'", field.field_type)))?;
        if field.required {
            let text = if field.sensitive {
                dialoguer::Password::new()
                    .with_prompt(format!("{} ({})", field.label, field.key))
                    .interact()
            } else {
                dialoguer::Input::new()
                    .with_prompt(format!("{} ({})", field.label, field.key))
                    .allow_empty(true)
                    .interact_text()
            }
            .map_err(|_| usage("interactive input failed"))?;
            values.push(TemplateValueInput {
                key: field.key.clone(),
                value: field_value_from_frame(field_type, field.sensitive, &text),
            });
        }
    }
    Ok(values)
}

/// Shared create adapter for `kavrix add`, `kavrix credential create`, and
/// `kavrix item create`.
#[allow(clippy::too_many_lines)] // Single sequential create flow; splitting harms readability.
pub(crate) fn run_create(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
    name: Option<String>,
    template_id: Option<String>,
) -> Result<CommandOutcome, AppError> {
    // Exactly one secret-input channel may be selected; mixing frames would
    // silently discard input the operator supplied.
    let input_channels = [
        "value-stdin",
        "value-stdin-base64",
        "values-stdin",
        "definition-stdin",
    ]
    .iter()
    .filter(|id| flag(matches, id))
    .count();
    if input_channels > 1 {
        return Err(usage(
            "--value-stdin, --value-stdin-base64, --values-stdin, and --definition-stdin are mutually exclusive",
        ));
    }
    let frames_needed = count_command_frames(
        matches,
        &[
            "value-stdin",
            "value-stdin-base64",
            "values-stdin",
            "definition-stdin",
        ],
    );
    let stdin_flags = frames_needed > 0;
    let (service, mut frames) = unlock(matches, context, frames_needed)?;

    let interactive =
        !stdin_flags && std::io::stdin().is_terminal() && std::io::stdout().is_terminal();

    // Resolve the template (explicit id, or interactive picker).
    let template_id = match (template_id, explicit(matches, "template")) {
        (Some(id), _) | (None, Some(id)) => id,
        (None, None) if interactive => {
            let templates = service.list_templates();
            let labels: Vec<String> = templates
                .iter()
                .map(|template| format!("{} — {}", template.id, template.display_name))
                .collect();
            let default = templates
                .iter()
                .position(|template| template.id == "generic-secret")
                .unwrap_or(0);
            let index = dialoguer::Select::new()
                .with_prompt("Template")
                .items(&labels)
                .default(default)
                .interact()
                .map_err(|_| usage("template selection failed"))?;
            templates[index].id.clone()
        }
        (None, None) => "generic-secret".to_owned(),
    };
    let template = service
        .template_details(&template_id)
        .map_err(credential_error)?;

    // Resolve the credential name.
    let name = match (name, positional(matches, &["name", "title"])) {
        (Some(name), _) => name,
        (None, Some(name)) => name.to_owned(),
        (None, None) if interactive => dialoguer::Input::new()
            .with_prompt("Credential name")
            .interact_text()
            .map_err(|_| usage("name input failed"))?,
        (None, None) => return Err(usage("a credential name is required")),
    };

    // Full-definition stdin frame wins over per-field inputs.
    let mut description = explicit(matches, "description");
    let mut tags: Vec<String> = if has_arg(matches, "tag") {
        matches
            .get_many::<String>("tag")
            .map(|values| values.cloned().collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let mut expires_at = explicit(matches, "expires-at");
    let mut template_values: Vec<TemplateValueInput> = Vec::new();
    let mut custom_fields: Vec<CustomFieldInput> = Vec::new();

    if flag(matches, "definition-stdin") {
        let raw = frames
            .pop_front()
            .ok_or_else(|| usage("missing definition frame"))?;
        let parsed = parse_definition_frame(raw.expose_secret(), &template)?;
        if let Some(value) = parsed.description {
            description = Some(value);
        }
        if !parsed.tags.is_empty() {
            tags = parsed.tags;
        }
        if parsed.expires_at.is_some() {
            expires_at = parsed.expires_at;
        }
        template_values = parsed.values;
        custom_fields = parsed.custom_fields;
    } else if flag(matches, "values-stdin") {
        let raw = frames
            .pop_front()
            .ok_or_else(|| usage("missing values frame"))?;
        template_values = template_values_from_json(&template, raw.expose_secret())?;
    } else if flag(matches, "value-stdin") || flag(matches, "value-stdin-base64") {
        let required: Vec<_> = template
            .fields
            .iter()
            .filter(|field| field.required)
            .collect();
        if required.len() != 1 {
            return Err(usage(format!(
                "--value-stdin supports only single-required-value templates; '{}' requires {} fields (use --values-stdin)",
                template.id,
                required.len()
            )));
        }
        let frame = frames
            .pop_front()
            .ok_or_else(|| usage("missing value frame"))?;
        let text = if flag(matches, "value-stdin-base64") {
            base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                frame.expose_secret().trim(),
            )
            .map_err(|_| usage("the base64 value frame is invalid"))
            .and_then(|bytes| {
                String::from_utf8(bytes).map_err(|_| usage("the base64 value frame is not UTF-8"))
            })?
        } else {
            frame.expose_secret().to_owned()
        };
        let field = required[0];
        let field_type =
            crate::modules::credential::domain::CredentialFieldType::from_legacy_wire_name(
                &field.field_type,
            )
            .ok_or_else(|| usage("unsupported template field type"))?;
        template_values.push(TemplateValueInput {
            key: field.key.clone(),
            value: field_value_from_frame(field_type, field.sensitive, &text),
        });
    } else if interactive {
        template_values = interactive_values(&template)?;
    } else {
        return Err(usage(
            "non-interactive creation requires --value-stdin, --values-stdin, or --definition-stdin",
        ));
    }

    // --overwrite: replace the primary value of an existing same-name
    // credential for single-value templates.
    if flag(matches, "overwrite") {
        let required: Vec<_> = template
            .fields
            .iter()
            .filter(|field| field.required)
            .collect();
        if required.len() != 1 || template_values.len() != 1 {
            return Err(usage("--overwrite supports only single-value templates"));
        }
        let reference = CredentialReference::Name(name.clone());
        let existing = details_for(&service, matches, &reference)?;
        let update = template_values.remove(0);
        let receipt = service
            .update_field(UpdateFieldRequest {
                vault_id: vault_opt(matches),
                reference,
                expected_revision: existing.revision,
                field_key: update.key,
                value: MaskedUpdate::Replace(update.value),
            })
            .map_err(credential_error)?;
        return mutation_outcome(matches, invocation, &receipt);
    }

    let receipt = service
        .create_credential(CreateCredentialRequest {
            vault_id: vault_opt(matches),
            template_id: template.id.clone(),
            name,
            description,
            folder: explicit(matches, "folder"),
            tags,
            expires_at,
            rotation_interval_days: None,
            template_values,
            custom_fields,
        })
        .map_err(credential_error)?;
    mutation_outcome(matches, invocation, &receipt)
}

struct DefinitionFrame {
    description: Option<String>,
    tags: Vec<String>,
    expires_at: Option<String>,
    values: Vec<TemplateValueInput>,
    custom_fields: Vec<CustomFieldInput>,
}

/// Parses a bounded `--definition-stdin` JSON document.
fn parse_definition_frame(
    raw: &str,
    template: &CredentialTemplateDetail,
) -> Result<DefinitionFrame, AppError> {
    const MAX_DEFINITION_BYTES: usize = 1_048_576;
    if raw.len() > MAX_DEFINITION_BYTES {
        return Err(usage("the --definition-stdin frame exceeds 1 MiB"));
    }
    let value: serde_json::Value = serde_json::from_str(raw)
        .map_err(|_| usage("the --definition-stdin frame is not valid JSON"))?;
    let serde_json::Value::Object(map) = value else {
        return Err(usage("the --definition-stdin frame must be a JSON object"));
    };
    for key in map.keys() {
        if !KNOWN_DEFINITION_KEYS.contains(&key.as_str()) {
            return Err(usage(format!("unknown definition key '{key}'")));
        }
    }
    let values = match map.get("values") {
        Some(serde_json::Value::Object(values)) => template_values_from_json(
            template,
            &serde_json::Value::Object(values.clone()).to_string(),
        )?,
        Some(_) => return Err(usage("'values' must be a JSON object")),
        None => Vec::new(),
    };
    let mut custom_fields = Vec::new();
    if let Some(entries) = map.get("customFields") {
        let serde_json::Value::Array(entries) = entries else {
            return Err(usage("'customFields' must be an array"));
        };
        for entry in entries.iter().take(100) {
            let serde_json::Value::Object(entry) = entry else {
                return Err(usage("custom field entries must be objects"));
            };
            let get = |key: &str| entry.get(key).and_then(serde_json::Value::as_str);
            let field_type = parse_field_type(
                get("type").ok_or_else(|| usage("custom field 'type' is required"))?,
            )?;
            let value = entry
                .get("value")
                .map(|raw| {
                    field_value_from_json(
                        field_type,
                        entry
                            .get("sensitive")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or_else(|| field_type.inherently_sensitive()),
                        raw,
                    )
                })
                .transpose()?;
            custom_fields.push(CustomFieldInput {
                key: get("key")
                    .ok_or_else(|| usage("custom field 'key' is required"))?
                    .to_owned(),
                label: get("label")
                    .ok_or_else(|| usage("custom field 'label' is required"))?
                    .to_owned(),
                description: get("description").map(str::to_owned),
                field_type,
                required: entry
                    .get("required")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                repeatable: false,
                sensitive: entry.get("sensitive").and_then(serde_json::Value::as_bool),
                validation: ValidationConstraints::default(),
                value,
            });
        }
    }
    Ok(DefinitionFrame {
        description: map
            .get("description")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        tags: map
            .get("tags")
            .and_then(serde_json::Value::as_array)
            .map(|tags| {
                tags.iter()
                    .filter_map(|tag| tag.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default(),
        expires_at: map
            .get("expiresAt")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        values,
        custom_fields,
    })
}

/// `kavrix template list`.
pub(crate) fn run_template_list(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    // Template metadata is secret-free registry data, but resolving the service
    // keeps one uniform composition path; unlock is not required.
    let service = credential::service(context)?;
    let templates = service.list_templates();
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({
            "templates": templates
                .iter()
                .map(|template| json!({
                    "id": template.id,
                    "displayName": template.display_name,
                    "description": template.description,
                    "category": template.category,
                    "schemaVersion": template.schema_version,
                    "requiredFields": template.required_fields,
                    "optionalFields": template.optional_fields,
                    "customFieldsAllowed": template.custom_fields_allowed,
                }))
                .collect::<Vec<_>>(),
        }))
    } else {
        let mut output = String::new();
        for template in &templates {
            let _ = writeln!(output, "{}\t{}", template.id, template.display_name);
        }
        Ok(text_outcome(output))
    }
}

/// `kavrix template show <id>`.
pub(crate) fn run_template_show(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let id =
        positional(matches, &["id", "name"]).ok_or_else(|| usage("a template id is required"))?;
    let service = credential::service(context)?;
    let detail = service.template_details(id).map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&template_detail_json(&detail))
    } else {
        let mut output = format!(
            "{} — {}\n{}\nFields:\n",
            detail.id, detail.display_name, detail.description
        );
        for field in &detail.fields {
            let _ = writeln!(
                output,
                "  {} ({}){}{}",
                field.key,
                field.field_type,
                if field.required { " required" } else { "" },
                if field.sensitive { " sensitive" } else { "" },
            );
        }
        Ok(text_outcome(output))
    }
}

fn template_detail_json(detail: &CredentialTemplateDetail) -> serde_json::Value {
    json!({
        "id": detail.id,
        "displayName": detail.display_name,
        "description": detail.description,
        "category": detail.category,
        "schemaVersion": detail.schema_version,
        "customFieldsAllowed": detail.custom_fields_allowed,
        "fields": detail
            .fields
            .iter()
            .map(|field| json!({
                "key": field.key,
                "label": field.label,
                "description": field.description,
                "type": field.field_type,
                "required": field.required,
                "sensitive": field.sensitive,
                "repeatable": field.repeatable,
                "copyable": field.copyable,
                "copyPolicy": field.copy_policy,
                "revealPolicy": field.reveal_policy,
                "sortOrder": field.sort_order,
            }))
            .collect::<Vec<_>>(),
    })
}

/// `kavrix template validate` (`--definition-stdin`).
pub(crate) fn run_template_validate(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    if !flag(matches, "definition-stdin") {
        return Err(usage(
            "template validation requires --definition-stdin with one JSON draft frame",
        ));
    }
    // Draft validation reads only the definition frame; no unlock frames.
    let mut stdin = std::io::stdin().lock();
    let frames = crate::commands::init::frames::read_secret_frames(&mut stdin, 1)
        .map_err(|error| usage(error.message()))?;
    let raw = frames[0].expose_secret();
    let value: serde_json::Value = serde_json::from_str(raw)
        .map_err(|_| usage("the --definition-stdin frame is not valid JSON"))?;
    let serde_json::Value::Object(map) = value else {
        return Err(usage("the --definition-stdin frame must be a JSON object"));
    };
    let template_id = map
        .get("templateId")
        .or_else(|| map.get("template"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .or_else(|| explicit(matches, "template"))
        .ok_or_else(|| usage("the draft requires a 'templateId'"))?;
    let service = credential::service(context)?;
    let template = service
        .template_details(&template_id)
        .map_err(credential_error)?;
    let parsed = parse_definition_frame(raw, &template)?;
    let result = service.validate_template_draft(TemplateDraftRequest {
        template_id: template.id.clone(),
        name: map
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        values: parsed.values,
        custom_fields: parsed.custom_fields,
    });
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({
            "templateId": result.template_id,
            "valid": result.valid,
            "issues": result
                .issues
                .iter()
                .map(|issue| json!({
                    "field": issue.field,
                    "code": issue.code,
                    "message": issue.message,
                }))
                .collect::<Vec<_>>(),
        }))
    } else {
        let mut output = String::new();
        if result.valid {
            output.push_str("Draft is valid.\n");
        } else {
            for issue in &result.issues {
                let _ = writeln!(
                    output,
                    "{} [{}]: {}",
                    issue.field, issue.code, issue.message
                );
            }
        }
        Ok(text_outcome(output))
    }
}

/// `kavrix template create|edit|duplicate|remove` — always an honest typed
/// unsupported failure from the service.
pub(crate) fn run_template_unsupported(
    matches: &ArgMatches,
    context: &AppContext,
    action: &str,
) -> Result<CommandOutcome, AppError> {
    let _ = matches;
    let service = credential::service(context)?;
    let result = match action {
        "edit" => service.update_template(),
        "remove" => service.remove_template(),
        _ => service.create_template(),
    };
    result.map_err(credential_error)?;
    Ok(CommandOutcome::silent())
}

/// `kavrix item history list`.
pub(crate) fn run_history_list(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let reference = structured_reference(matches)?;
    let limit = match explicit(matches, "limit") {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| usage("--limit must be a positive number"))?,
        None => 50,
    };
    let service = unlocked_service(matches, context)?;
    let (entries, total) = service
        .history_list(&HistoryListRequest {
            vault_id: vault_opt(matches),
            reference,
            offset: 0,
            limit,
        })
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({
            "items": entries.iter().map(history_json).collect::<Vec<_>>(),
            "total": total,
        }))
    } else {
        Ok(text_outcome(history_list_text(&entries, total)))
    }
}

/// `kavrix item history show`.
pub(crate) fn run_history_show(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let reference = structured_reference(matches)?;
    let version_id = positional(matches, &["version"])
        .ok_or_else(|| usage("a history version id is required"))?
        .to_owned();
    let service = unlocked_service(matches, context)?;
    let entry = service
        .history_get_metadata(&HistoryVersionRequest {
            vault_id: vault_opt(matches),
            reference,
            version_id,
        })
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&history_json(&entry))
    } else {
        Ok(text_outcome(history_entry_text(&entry)))
    }
}

/// `kavrix item history restore`.
pub(crate) fn run_history_restore(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let reference = structured_reference(matches)?;
    let version_id = positional(matches, &["version"])
        .ok_or_else(|| usage("a history version id is required"))?
        .to_owned();
    let mut confirmed = flag(matches, "yes");
    if !confirmed {
        confirmed = confirm_interactive("Restore this history version as a new revision?")?;
    }
    if !confirmed {
        return Err(AppError::new(
            crate::core::errors::ErrorCode::ConfirmationRequired,
            "restore was declined",
        ));
    }
    let service = unlocked_service(matches, context)?;
    // Restoration is an optimistic-concurrency mutation: the adapter reads
    // the current revision as its precondition, exactly like rename/remove.
    let details = details_for(&service, matches, &reference)?;
    let receipt = service
        .history_restore(&HistoryRestoreRequest {
            vault_id: vault_opt(matches),
            reference,
            version_id: version_id.clone(),
            expected_revision: details.revision,
            confirmed: true,
        })
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({
            "id": receipt.credential_id,
            "revision": receipt.credential_revision,
            "vaultRevision": receipt.vault_revision,
        }))
    } else {
        Ok(text_outcome(format!(
            "Restored {} as revision {}.\n",
            crate::presentation::terminal::sanitize_control_text(&version_id),
            receipt.credential_revision
        )))
    }
}

fn history_json(entry: &HistoryVersionMetadata) -> serde_json::Value {
    json!({
        "versionId": entry.version_id,
        "credentialId": entry.credential_id,
        "vaultId": entry.vault_id,
        "sourceRevision": entry.source_revision,
        "createdAt": entry.created_at,
        "changeCategory": entry.change_category,
        "changeSummary": entry.change_summary,
        "changedFields": entry.changed_fields,
        "restoredFromVersion": entry.restored_from_version,
        "historicalSchemaVersion": entry.historical_schema_version,
        "restorable": entry.restorable,
        "metadataOnly": entry.metadata_only,
    })
}

fn history_list_text(entries: &[HistoryVersionMetadata], total: usize) -> String {
    if entries.is_empty() {
        return "No history versions.\n".to_owned();
    }
    let mut output = format!("History versions ({total} total):\n");
    for entry in entries {
        let _ = writeln!(output, "{}", history_entry_text(entry).trim_end());
    }
    output
}

fn history_entry_text(entry: &HistoryVersionMetadata) -> String {
    let mut output = format!(
        "{}  revision {}  {}  {}{}\n",
        crate::presentation::terminal::sanitize_control_text(&entry.version_id),
        entry.source_revision,
        crate::presentation::terminal::sanitize_control_text(&entry.created_at),
        crate::presentation::terminal::sanitize_control_text(&entry.change_summary),
        if entry.restorable {
            ""
        } else if entry.metadata_only {
            " [metadata only]"
        } else {
            " [not restorable]"
        }
    );
    if !entry.changed_fields.is_empty() {
        let _ = writeln!(
            output,
            "  changed fields: {}",
            crate::presentation::terminal::sanitize_control_text(&entry.changed_fields.join(", "))
        );
    }
    output
}
