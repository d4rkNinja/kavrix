//! Thin CLI adapters for folder, tag, credential-move, and secure-note routes.
//! All validation, transactions, persistence, and security decisions remain in
//! the shared Rust services.

use std::fmt::Write as _;

use clap::ArgMatches;
use serde_json::{Value, json};

use super::credential::{
    confirm_interactive, credential_error, decode_base64_frame, explicit, flag, has_arg,
    json_outcome, json_requested, text_outcome, unlock, usage,
};
use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::AppError;
use crate::modules::credential::domain::MaskedUpdate;
use crate::modules::credential::folders::{
    CreateFolderRequest, FolderDetails, FolderMutationReceipt, FolderRemoveStrategy, FolderService,
    FolderTreeNode, MoveCredentialsRequest, RemoveFolderRequest, UpdateFolderRequest,
};
use crate::modules::credential::service::CredentialReference;
use crate::modules::credential::tags::{
    CreateTagRequest, TagDetails, TagMutationReceipt, TagService, UpdateTagRequest,
};
use crate::modules::note::{
    CreateNoteRequest, ListNotesRequest, NoteFormat, NoteHistoryEntry, NoteHistoryListRequest,
    NoteHistoryRestoreRequest, NoteHistoryVersionRequest, NoteMetadata, NoteMutationReceipt,
    NoteReference, NoteSensitivity, NoteService, UpdateNoteRequest,
};
use crate::presentation::terminal::sanitize_control_text;
use crate::security::secrets::SecretString;

fn positional(matches: &ArgMatches, id: &str) -> Result<String, AppError> {
    matches
        .get_one::<String>(id)
        .cloned()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| usage(format!("a {id} argument is required")))
}

fn repeated(matches: &ArgMatches, id: &str) -> Vec<String> {
    if !has_arg(matches, id) {
        return Vec::new();
    }
    matches
        .get_many::<String>(id)
        .map(|values| values.cloned().collect())
        .unwrap_or_default()
}

fn folder_service(context: &AppContext) -> Result<std::sync::Arc<FolderService>, AppError> {
    context.services().folder_service::<FolderService>()
}

fn tag_service(context: &AppContext) -> Result<std::sync::Arc<TagService>, AppError> {
    context.services().tag_service::<TagService>()
}

fn note_service(context: &AppContext) -> Result<std::sync::Arc<NoteService>, AppError> {
    context.services().note_service::<NoteService>()
}

fn credential_reference(
    matches: &ArgMatches,
    positional_id: &str,
) -> Result<CredentialReference, AppError> {
    if let Some(id) = explicit(matches, "credential-id") {
        return Ok(CredentialReference::Id(id));
    }
    Ok(CredentialReference::Name(positional(
        matches,
        positional_id,
    )?))
}

fn note_reference(matches: &ArgMatches) -> Result<NoteReference, AppError> {
    let credential = explicit(matches, "credential").map(CredentialReference::Name);
    Ok(NoteReference {
        reference: positional(matches, "title")?,
        credential,
    })
}

fn folder_json(folder: &FolderDetails) -> Value {
    json!({
        "id": folder.id,
        "parentId": folder.parent_id,
        "name": sanitize_control_text(&folder.name),
        "path": sanitize_control_text(&folder.path),
        "description": folder.description.as_deref().map(sanitize_control_text),
        "icon": folder.icon,
        "color": folder.color,
        "sortOrder": folder.sort_order,
        "credentialCount": folder.credential_count,
        "childCount": folder.child_count,
        "revision": folder.revision,
        "createdAt": folder.created_at,
        "updatedAt": folder.updated_at,
    })
}

fn folder_receipt_json(receipt: &FolderMutationReceipt) -> Value {
    json!({
        "folderId": receipt.folder_id,
        "folderRevision": receipt.folder_revision,
        "vaultRevision": receipt.vault_revision,
        "affectedFolders": receipt.affected_folders,
        "affectedCredentials": receipt.affected_credentials,
        "affectedNotes": receipt.affected_notes,
    })
}

fn mutation_outcome(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    value: &Value,
    text: impl Into<String>,
) -> Result<CommandOutcome, AppError> {
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(value)
    } else {
        Ok(text_outcome(text))
    }
}

fn folder_text(folder: &FolderDetails) -> String {
    format!(
        "{}\t{}\t{} credentials\t{} children\trevision {}\n",
        sanitize_control_text(&folder.path),
        folder.id,
        folder.credential_count,
        folder.child_count,
        folder.revision
    )
}

fn tree_text(nodes: &[FolderTreeNode], depth: usize, output: &mut String) {
    for node in nodes {
        output.push_str(&"  ".repeat(depth));
        output.push_str(&sanitize_control_text(&node.folder.name));
        let _ = writeln!(output, " ({} credentials)", node.folder.credential_count);
        tree_text(&node.children, depth + 1, output);
    }
}

pub(crate) fn run_folder_create(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let receipt = folder_service(context)?
        .create(CreateFolderRequest {
            vault_id: explicit(matches, "vault"),
            parent: explicit(matches, "parent"),
            name: positional(matches, "name")?,
            description: explicit(matches, "description"),
            icon: explicit(matches, "icon"),
            color: explicit(matches, "color"),
            sort_order: explicit(matches, "sort-order")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0),
        })
        .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &folder_receipt_json(&receipt),
        format!("created folder {}\n", receipt.folder_id),
    )
}

pub(crate) fn run_folder_list(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let service = folder_service(context)?;
    let parent_value = explicit(matches, "parent");
    let parent = if flag(matches, "root") {
        Some(None)
    } else {
        parent_value.as_deref().map(Some)
    };
    let rows = service
        .list(explicit(matches, "vault").as_deref(), parent)
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({"items": rows.iter().map(folder_json).collect::<Vec<_>>()}))
    } else {
        Ok(text_outcome(
            rows.iter().map(folder_text).collect::<String>(),
        ))
    }
}

pub(crate) fn run_folder_tree(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let tree = folder_service(context)?
        .tree(explicit(matches, "vault").as_deref())
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        fn node_json(node: &FolderTreeNode) -> Value {
            json!({"folder": folder_json(&node.folder), "children": node.children.iter().map(node_json).collect::<Vec<_>>()})
        }
        json_outcome(&json!({"items": tree.iter().map(node_json).collect::<Vec<_>>()}))
    } else {
        let mut output = String::new();
        tree_text(&tree, 0, &mut output);
        Ok(text_outcome(output))
    }
}

pub(crate) fn run_folder_show(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let folder = folder_service(context)?
        .get(
            explicit(matches, "vault").as_deref(),
            &positional(matches, "folder")?,
        )
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&folder_json(&folder))
    } else {
        Ok(text_outcome(folder_text(&folder)))
    }
}

fn current_folder(
    matches: &ArgMatches,
    service: &FolderService,
) -> Result<FolderDetails, AppError> {
    service
        .get(
            explicit(matches, "vault").as_deref(),
            &positional(matches, "folder")?,
        )
        .map_err(credential_error)
}

pub(crate) fn run_folder_rename(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let service = folder_service(context)?;
    let current = current_folder(matches, &service)?;
    let receipt = service
        .update(UpdateFolderRequest {
            vault_id: explicit(matches, "vault"),
            reference: positional(matches, "folder")?,
            expected_revision: current.revision,
            name: MaskedUpdate::Replace(positional(matches, "new-name")?),
            description: MaskedUpdate::Keep,
            icon: MaskedUpdate::Keep,
            color: MaskedUpdate::Keep,
            sort_order: MaskedUpdate::Keep,
        })
        .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &folder_receipt_json(&receipt),
        format!("renamed folder {}\n", receipt.folder_id),
    )
}

pub(crate) fn run_folder_edit(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let service = folder_service(context)?;
    let current = current_folder(matches, &service)?;
    let patch = |id: &str| {
        if flag(matches, &format!("clear-{id}")) {
            MaskedUpdate::Clear
        } else if let Some(value) = explicit(matches, id) {
            MaskedUpdate::Replace(value)
        } else {
            MaskedUpdate::Keep
        }
    };
    let sort_order = explicit(matches, "sort-order")
        .map(|v| {
            v.parse::<u32>()
                .map_err(|_| usage("sort order must be a nonnegative integer"))
        })
        .transpose()?;
    let receipt = service
        .update(UpdateFolderRequest {
            vault_id: explicit(matches, "vault"),
            reference: positional(matches, "folder")?,
            expected_revision: current.revision,
            name: MaskedUpdate::Keep,
            description: patch("description"),
            icon: patch("icon"),
            color: patch("color"),
            sort_order: sort_order.map_or(MaskedUpdate::Keep, MaskedUpdate::Replace),
        })
        .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &folder_receipt_json(&receipt),
        format!("updated folder {}\n", receipt.folder_id),
    )
}

pub(crate) fn run_folder_move(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let service = folder_service(context)?;
    let current = current_folder(matches, &service)?;
    if !flag(matches, "root") && explicit(matches, "parent").is_none() {
        return Err(usage("folder move requires --parent <folder> or --root"));
    }
    let receipt = service
        .move_folder(
            explicit(matches, "vault").as_deref(),
            &positional(matches, "folder")?,
            current.revision,
            explicit(matches, "parent").as_deref(),
        )
        .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &folder_receipt_json(&receipt),
        format!("moved folder {}\n", receipt.folder_id),
    )
}

pub(crate) fn run_folder_remove(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let service = folder_service(context)?;
    let current = current_folder(matches, &service)?;
    let strategy = if flag(matches, "recursive") {
        FolderRemoveStrategy::Recursive
    } else if flag(matches, "contents-to-root") {
        FolderRemoveStrategy::MoveContentsToRoot
    } else if flag(matches, "contents-to-parent") {
        FolderRemoveStrategy::MoveContentsToParent
    } else {
        FolderRemoveStrategy::Empty
    };
    let confirmed = flag(matches, "confirm")
        || confirm_interactive(
            "Remove the selected folder with the requested content-handling strategy?",
        )?;
    let receipt = service
        .remove(RemoveFolderRequest {
            vault_id: explicit(matches, "vault"),
            reference: positional(matches, "folder")?,
            expected_revision: current.revision,
            strategy,
            confirmed,
        })
        .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &folder_receipt_json(&receipt),
        format!(
            "removed folder {}; affected credentials: {}\n",
            receipt.folder_id, receipt.affected_credentials
        ),
    )
}

pub(crate) fn run_credential_move(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    if !flag(matches, "root") && explicit(matches, "folder").is_none() {
        return Err(usage(
            "credential move requires --folder <folder> or --root",
        ));
    }
    let service = folder_service(context)?;
    let receipt = service
        .move_credentials(MoveCredentialsRequest {
            vault_id: explicit(matches, "vault"),
            references: vec![credential_reference(matches, "credential")?],
            expected_revisions: vec![
                explicit(matches, "expected-revision").and_then(|v| v.parse::<u64>().ok()),
            ],
            target_folder: explicit(matches, "folder"),
        })
        .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &json!({"credentialIds": receipt.credential_ids, "vaultRevision": receipt.vault_revision}),
        "moved credential\n",
    )
}

fn tag_json(tag: &TagDetails) -> Value {
    json!({"id": tag.id, "name": sanitize_control_text(&tag.name), "normalizedName": tag.normalized_name, "color": tag.color, "usageCount": tag.usage_count, "noteUsageCount": tag.note_usage_count, "revision": tag.revision, "createdAt": tag.created_at, "updatedAt": tag.updated_at})
}

fn tag_receipt_json(receipt: &TagMutationReceipt) -> Value {
    json!({"tagId": receipt.tag_id, "tagRevision": receipt.tag_revision, "vaultRevision": receipt.vault_revision, "affectedCredentials": receipt.affected_credentials, "affectedNotes": receipt.affected_notes})
}

fn tag_text(tag: &TagDetails) -> String {
    format!(
        "{}\t{}\t{} uses\trevision {}\n",
        sanitize_control_text(&tag.name),
        tag.id,
        tag.usage_count,
        tag.revision
    )
}

fn current_tag(matches: &ArgMatches, service: &TagService) -> Result<TagDetails, AppError> {
    service
        .get(
            explicit(matches, "vault").as_deref(),
            &positional(matches, "tag")?,
        )
        .map_err(credential_error)
}

pub(crate) fn run_tag_create(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let receipt = tag_service(context)?
        .create(CreateTagRequest {
            vault_id: explicit(matches, "vault"),
            name: positional(matches, "name")?,
            color: explicit(matches, "color"),
        })
        .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &tag_receipt_json(&receipt),
        format!("created tag {}\n", receipt.tag_id),
    )
}

pub(crate) fn run_tag_list(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let rows = tag_service(context)?
        .list(
            explicit(matches, "vault").as_deref(),
            explicit(matches, "query").as_deref(),
        )
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({"items": rows.iter().map(tag_json).collect::<Vec<_>>()}))
    } else {
        Ok(text_outcome(rows.iter().map(tag_text).collect::<String>()))
    }
}

pub(crate) fn run_tag_show(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let tag = tag_service(context)?
        .get(
            explicit(matches, "vault").as_deref(),
            &positional(matches, "tag")?,
        )
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&tag_json(&tag))
    } else {
        Ok(text_outcome(tag_text(&tag)))
    }
}

fn update_tag(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
    rename_only: bool,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let service = tag_service(context)?;
    let current = current_tag(matches, &service)?;
    let name = if rename_only {
        MaskedUpdate::Replace(positional(matches, "new-name")?)
    } else if let Some(name) = explicit(matches, "name") {
        MaskedUpdate::Replace(name)
    } else {
        MaskedUpdate::Keep
    };
    let color = if flag(matches, "clear-color") {
        MaskedUpdate::Clear
    } else if let Some(color) = explicit(matches, "color") {
        MaskedUpdate::Replace(color)
    } else {
        MaskedUpdate::Keep
    };
    let receipt = service
        .update(UpdateTagRequest {
            vault_id: explicit(matches, "vault"),
            reference: positional(matches, "tag")?,
            expected_revision: current.revision,
            name,
            color,
        })
        .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &tag_receipt_json(&receipt),
        format!("updated tag {}\n", receipt.tag_id),
    )
}

pub(crate) fn run_tag_rename(
    m: &ArgMatches,
    i: &CommandInvocation,
    c: &AppContext,
) -> Result<CommandOutcome, AppError> {
    update_tag(m, i, c, true)
}
pub(crate) fn run_tag_edit(
    m: &ArgMatches,
    i: &CommandInvocation,
    c: &AppContext,
) -> Result<CommandOutcome, AppError> {
    update_tag(m, i, c, false)
}

pub(crate) fn run_tag_assign(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
    assign: bool,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let service = tag_service(context)?;
    let credential = credential_reference(matches, "credential")?;
    let mut tags = vec![positional(matches, "tag")?];
    tags.extend(repeated(matches, "extra-tag"));
    let expected = explicit(matches, "expected-revision").and_then(|v| v.parse::<u64>().ok());
    let receipt = if assign {
        service.assign(
            explicit(matches, "vault").as_deref(),
            &credential,
            expected,
            &tags,
        )
    } else {
        service.unassign(
            explicit(matches, "vault").as_deref(),
            &credential,
            expected,
            &tags,
        )
    }
    .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &tag_receipt_json(&receipt),
        if assign {
            "assigned tags\n"
        } else {
            "unassigned tags\n"
        },
    )
}

pub(crate) fn run_tag_merge(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let service = tag_service(context)?;
    let source = positional(matches, "source")?;
    let current = service
        .get(explicit(matches, "vault").as_deref(), &source)
        .map_err(credential_error)?;
    let receipt = service
        .merge(
            explicit(matches, "vault").as_deref(),
            &source,
            &positional(matches, "target")?,
            current.revision,
        )
        .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &tag_receipt_json(&receipt),
        format!("merged tag into {}\n", receipt.tag_id),
    )
}

pub(crate) fn run_tag_remove(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let service = tag_service(context)?;
    let current = current_tag(matches, &service)?;
    let confirmed = flag(matches, "confirm")
        || confirm_interactive(
            "Remove this tag and all of its associations? Credentials and notes are preserved.",
        )?;
    let receipt = service
        .remove(
            explicit(matches, "vault").as_deref(),
            &positional(matches, "tag")?,
            current.revision,
            confirmed,
        )
        .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &tag_receipt_json(&receipt),
        format!("removed tag {}\n", receipt.tag_id),
    )
}

fn note_json(note: &NoteMetadata) -> Value {
    json!({"id": note.id, "credentialId": note.credential_id, "folderId": note.folder_id, "title": sanitize_control_text(&note.title), "format": note.format, "sensitivity": note.sensitivity, "tags": note.tags, "tagIds": note.tag_ids, "pinned": note.pinned, "revision": note.revision, "createdAt": note.created_at, "updatedAt": note.updated_at})
}

fn note_text(note: &NoteMetadata) -> String {
    format!(
        "{}{}\t{}\t{}\trevision {}\n",
        if note.pinned { "📌 " } else { "" },
        sanitize_control_text(&note.title),
        note.sensitivity,
        note.updated_at,
        note.revision
    )
}

fn note_receipt_json(receipt: &NoteMutationReceipt) -> Value {
    json!({"noteId": receipt.note_id, "noteRevision": receipt.note_revision, "vaultRevision": receipt.vault_revision})
}

fn note_history_json(entry: &NoteHistoryEntry) -> Value {
    json!({"versionId": entry.version_id, "sourceRevision": entry.source_revision, "createdAt": entry.created_at, "changeCategory": entry.change_category, "changeSummary": sanitize_control_text(&entry.change_summary), "changedFields": entry.changed_fields, "restoredFromVersion": entry.restored_from_version, "sensitivity": entry.sensitivity, "archivedAt": entry.archived_at})
}

fn note_history_text(entry: &NoteHistoryEntry) -> String {
    format!(
        "{}\trevision {}\t{}\t{}\t{}\n",
        entry.version_id,
        entry.source_revision,
        entry.change_category,
        sanitize_control_text(&entry.change_summary),
        entry.created_at
    )
}

fn unlock_note_content(
    matches: &ArgMatches,
    context: &AppContext,
    required: bool,
) -> Result<Option<SecretString>, AppError> {
    let plain = flag(matches, "content-stdin");
    let base64 = flag(matches, "content-stdin-base64");
    if plain && base64 {
        return Err(usage("use only one note content stdin mode"));
    }
    if plain || base64 {
        let (_service, mut frames) = unlock(matches, context, 1)?;
        let frame = frames
            .pop_front()
            .ok_or_else(|| usage("missing note content stdin frame"))?;
        return Ok(Some(if base64 {
            SecretString::new(decode_base64_frame(&frame)?)
        } else {
            frame
        }));
    }
    unlock(matches, context, 0)?;
    if required {
        return Err(usage(
            "note content requires --content-stdin or --content-stdin-base64",
        ));
    }
    Ok(None)
}

fn note_format(matches: &ArgMatches) -> Result<NoteFormat, AppError> {
    NoteFormat::parse(explicit(matches, "format").as_deref().unwrap_or("plain"))
        .map_err(credential_error)
}
fn note_sensitivity(matches: &ArgMatches) -> Result<NoteSensitivity, AppError> {
    if flag(matches, "standard") {
        Ok(NoteSensitivity::Standard)
    } else {
        NoteSensitivity::parse(
            explicit(matches, "sensitivity")
                .as_deref()
                .unwrap_or("sensitive"),
        )
        .map_err(credential_error)
    }
}

pub(crate) fn run_note_create(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let note_content = unlock_note_content(matches, context, true)?
        .ok_or_else(|| usage("note content is required"))?;
    let receipt = note_service(context)?
        .create(CreateNoteRequest {
            vault_id: explicit(matches, "vault"),
            title: positional(matches, "title")?,
            content: note_content,
            format: note_format(matches)?,
            sensitivity: note_sensitivity(matches)?,
            credential: explicit(matches, "credential").map(CredentialReference::Name),
            folder: explicit(matches, "folder"),
            tags: repeated(matches, "tag"),
            pinned: flag(matches, "pin"),
        })
        .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &note_receipt_json(&receipt),
        format!("created note {}\n", receipt.note_id),
    )
}

pub(crate) fn run_note_list(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let rows = note_service(context)?
        .list(&ListNotesRequest {
            vault_id: explicit(matches, "vault"),
            credential: explicit(matches, "credential").map(CredentialReference::Name),
            folder: explicit(matches, "folder"),
            tags: repeated(matches, "tag"),
            pinned_only: flag(matches, "pinned"),
            query: explicit(matches, "query"),
            include_archived: flag(matches, "include-archived"),
            limit: explicit(matches, "limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(50)
                .clamp(1, 100),
        })
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({"items": rows.iter().map(note_json).collect::<Vec<_>>()}))
    } else {
        Ok(text_outcome(rows.iter().map(note_text).collect::<String>()))
    }
}

pub(crate) fn run_note_show(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let service = note_service(context)?;
    let reference = note_reference(matches)?;
    let metadata = service
        .get_metadata(explicit(matches, "vault").as_deref(), &reference)
        .map_err(credential_error)?;
    if flag(matches, "reveal") {
        let confirmed = flag(matches, "confirm")
            || confirm_interactive("Reveal sensitive note content in this terminal?")?;
        let note_content = service
            .reveal_content(explicit(matches, "vault").as_deref(), &reference, confirmed)
            .map_err(credential_error)?;
        if json_requested(matches, invocation.json_requested()) {
            return json_outcome(
                &json!({"metadata": note_json(&metadata), "content": note_content.expose_secret()}),
            );
        }
        return Ok(text_outcome(format!(
            "{}\n",
            sanitize_control_text(note_content.expose_secret())
        )));
    }
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&note_json(&metadata))
    } else {
        Ok(text_outcome(note_text(&metadata)))
    }
}

fn current_note(
    matches: &ArgMatches,
    service: &NoteService,
) -> Result<(NoteReference, NoteMetadata), AppError> {
    let reference = note_reference(matches)?;
    let metadata = service
        .get_metadata(explicit(matches, "vault").as_deref(), &reference)
        .map_err(credential_error)?;
    Ok((reference, metadata))
}

pub(crate) fn run_note_edit(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
    rename_only: bool,
) -> Result<CommandOutcome, AppError> {
    let note_content = unlock_note_content(matches, context, false)?;
    let service = note_service(context)?;
    let (reference, metadata) = current_note(matches, &service)?;
    let title = if rename_only {
        MaskedUpdate::Replace(positional(matches, "new-title")?)
    } else if let Some(title) = explicit(matches, "new-title") {
        MaskedUpdate::Replace(title)
    } else {
        MaskedUpdate::Keep
    };
    let format = explicit(matches, "format")
        .map(|value| NoteFormat::parse(&value).map_err(credential_error))
        .transpose()?
        .map_or(MaskedUpdate::Keep, MaskedUpdate::Replace);
    let sensitivity = explicit(matches, "sensitivity")
        .map(|value| NoteSensitivity::parse(&value).map_err(credential_error))
        .transpose()?
        .map_or(MaskedUpdate::Keep, MaskedUpdate::Replace);
    let receipt = service
        .update(UpdateNoteRequest {
            vault_id: explicit(matches, "vault"),
            reference,
            expected_revision: metadata.revision,
            title,
            content: note_content.map_or(MaskedUpdate::Keep, MaskedUpdate::Replace),
            format,
            sensitivity,
            folder: if flag(matches, "clear-folder") {
                MaskedUpdate::Clear
            } else {
                explicit(matches, "folder").map_or(MaskedUpdate::Keep, MaskedUpdate::Replace)
            },
            tags: if flag(matches, "clear-tags") {
                MaskedUpdate::Clear
            } else if has_arg(matches, "tag") {
                MaskedUpdate::Replace(repeated(matches, "tag"))
            } else {
                MaskedUpdate::Keep
            },
            pinned: MaskedUpdate::Keep,
            confirm_sensitivity_downgrade: flag(matches, "confirm-downgrade"),
        })
        .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &note_receipt_json(&receipt),
        format!("updated note {}\n", receipt.note_id),
    )
}

pub(crate) fn run_note_pin(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
    pinned: bool,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let service = note_service(context)?;
    let reference = note_reference(matches)?;
    let receipt = service
        .pin(explicit(matches, "vault").as_deref(), &reference, pinned)
        .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &note_receipt_json(&receipt),
        if pinned {
            "pinned note\n"
        } else {
            "unpinned note\n"
        },
    )
}

/// Clipboard auto-clear delay requested for note copies, consistent with the
/// TUI and desktop interfaces.
const NOTE_COPY_AUTO_CLEAR_SECONDS: u64 = 45;

pub(crate) fn run_note_copy(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let service = note_service(context)?;
    let (reference, metadata) = current_note(matches, &service)?;
    let confirmed = if metadata.sensitivity == "sensitive" {
        flag(matches, "confirm")
            || confirm_interactive("Copy sensitive note content to the OS clipboard?")?
    } else {
        true
    };
    service
        .copy_content(
            explicit(matches, "vault").as_deref(),
            &reference,
            confirmed,
            Some(NOTE_COPY_AUTO_CLEAR_SECONDS),
        )
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        return json_outcome(&json!({
            "copied": true,
            "noteId": metadata.id,
            "autoClearSeconds": NOTE_COPY_AUTO_CLEAR_SECONDS,
        }));
    }
    Ok(text_outcome(
        "copied note content to clipboard
",
    ))
}

pub(crate) fn run_note_remove(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let service = note_service(context)?;
    let (reference, metadata) = current_note(matches, &service)?;
    let confirmed = flag(matches, "confirm") || confirm_interactive("Archive this secure note?")?;
    let receipt = service
        .remove(
            explicit(matches, "vault").as_deref(),
            &reference,
            metadata.revision,
            confirmed,
        )
        .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &note_receipt_json(&receipt),
        format!("removed note {}\n", receipt.note_id),
    )
}

pub(crate) fn run_note_duplicate(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let service = note_service(context)?;
    let (reference, metadata) = current_note(matches, &service)?;
    let confirmed = if metadata.sensitivity == "sensitive" {
        flag(matches, "confirm") || confirm_interactive("Duplicate this sensitive secure note?")?
    } else {
        true
    };
    let receipt = service
        .duplicate(
            explicit(matches, "vault").as_deref(),
            &reference,
            explicit(matches, "new-title").as_deref(),
            confirmed,
        )
        .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &note_receipt_json(&receipt),
        format!("duplicated note {}\n", receipt.note_id),
    )
}

pub(crate) fn run_note_restore(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let service = note_service(context)?;
    let reference = note_reference(matches)?;
    let archived = service
        .list_archived(
            explicit(matches, "vault").as_deref(),
            reference.credential.as_ref(),
            100,
        )
        .map_err(credential_error)?
        .into_iter()
        .find(|note| note.id == reference.reference || note.title == reference.reference)
        .ok_or_else(|| usage("no archived secure note matches"))?;
    let confirmed =
        flag(matches, "confirm") || confirm_interactive("Restore this archived secure note?")?;
    let receipt = service
        .restore_archived(
            explicit(matches, "vault").as_deref(),
            &reference,
            archived.revision,
            confirmed,
        )
        .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &note_receipt_json(&receipt),
        format!("restored note {}\n", receipt.note_id),
    )
}

pub(crate) fn run_note_history_list(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let rows = note_service(context)?
        .history_list(&NoteHistoryListRequest {
            vault_id: explicit(matches, "vault"),
            reference: note_reference(matches)?,
            include_archived: flag(matches, "include-archived"),
            limit: explicit(matches, "limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(100)
                .clamp(1, 500),
        })
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        json_outcome(&json!({"items": rows.iter().map(note_history_json).collect::<Vec<_>>()}))
    } else {
        Ok(text_outcome(
            rows.iter().map(note_history_text).collect::<String>(),
        ))
    }
}

pub(crate) fn run_note_history_show(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let service = note_service(context)?;
    let historical_text = service
        .history_reveal(&NoteHistoryVersionRequest {
            vault_id: explicit(matches, "vault"),
            reference: note_reference(matches)?,
            version_id: positional(matches, "version")?,
            include_archived: flag(matches, "include-archived"),
            confirmed: flag(matches, "confirm")
                || confirm_interactive("Reveal this historical secure-note version?")?,
        })
        .map_err(credential_error)?;
    if json_requested(matches, invocation.json_requested()) {
        return json_outcome(&json!({"content": historical_text.expose_secret()}));
    }
    Ok(text_outcome(format!(
        "{}\n",
        sanitize_control_text(historical_text.expose_secret())
    )))
}

pub(crate) fn run_note_history_restore(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    unlock(matches, context, 0)?;
    let service = note_service(context)?;
    let reference = note_reference(matches)?;
    let metadata = match service.get_metadata(explicit(matches, "vault").as_deref(), &reference) {
        Ok(live) => live,
        Err(cause) => {
            // Archived notes are invisible to live resolution; look the
            // revision up in the archived list before giving up.
            let archived = service
                .list_archived(
                    explicit(matches, "vault").as_deref(),
                    reference.credential.as_ref(),
                    100,
                )
                .map_err(credential_error)?;
            archived
                .into_iter()
                .find(|note| note.id == reference.reference || note.title == reference.reference)
                .ok_or_else(|| credential_error(cause))?
        }
    };
    let confirmed = flag(matches, "confirm")
        || confirm_interactive("Restore this historical secure-note version?")?;
    let receipt = service
        .history_restore(&NoteHistoryRestoreRequest {
            vault_id: explicit(matches, "vault"),
            reference,
            version_id: positional(matches, "version")?,
            expected_revision: metadata.revision,
            confirmed,
            include_archived: flag(matches, "include-archived"),
        })
        .map_err(credential_error)?;
    mutation_outcome(
        matches,
        invocation,
        &note_receipt_json(&receipt),
        format!("restored note {}\n", receipt.note_id),
    )
}
