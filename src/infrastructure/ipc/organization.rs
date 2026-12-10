//! Thin Tauri adapters for shared folder, tag, credential movement, and
//! secure-note services. No business rule is implemented in this module.

use serde::Deserialize;
use serde_json::{Value, json};
use tauri::State;

use crate::modules::credential::domain::MaskedUpdate;
use crate::modules::credential::folders::{
    CreateFolderRequest, FolderDetails, FolderService, FolderTreeNode, MoveCredentialsRequest,
    RemoveFolderRequest, UpdateFolderRequest,
};
use crate::modules::credential::tags::{
    CreateTagRequest, TagDetails, TagService, UpdateTagRequest,
};
use crate::modules::note::{
    CreateNoteRequest, ListNotesRequest, NoteFormat, NoteHistoryEntry, NoteHistoryListRequest,
    NoteHistoryRestoreRequest, NoteHistoryVersionRequest, NoteMetadata, NoteReference,
    NoteSensitivity, NoteService, UpdateNoteRequest,
};
use crate::security::secrets::SecretString;

use super::credential::{
    ReferenceTransport, bounded, bounded_optional, bounded_vec, credential_error,
};
use super::tauri::{IpcError, deserialize_optional_secret_string, internal, ipc_error_named};

pub struct DesktopOrganizationState {
    folders: FolderService,
    tags: TagService,
    notes: NoteService,
}

impl DesktopOrganizationState {
    /// Wraps the organization services composed by `bootstrap`; IPC never
    /// constructs business services of its own.
    #[must_use]
    pub(crate) fn new(folders: FolderService, tags: TagService, notes: NoteService) -> Self {
        Self {
            folders,
            tags,
            notes,
        }
    }
}

async fn blocking<F>(operation: F) -> Result<Value, IpcError>
where
    F: FnOnce() -> Result<Value, IpcError> + Send + 'static,
{
    tauri::async_runtime::spawn_blocking(operation)
        .await
        .map_err(|_| internal("organization IPC task failed"))?
}

fn folder_json(folder: &FolderDetails) -> Value {
    json!({"id":folder.id,"parentId":folder.parent_id,"name":folder.name,"path":folder.path,"description":folder.description,"icon":folder.icon,"color":folder.color,"sortOrder":folder.sort_order,"credentialCount":folder.credential_count,"childCount":folder.child_count,"revision":folder.revision,"createdAt":folder.created_at,"updatedAt":folder.updated_at})
}

fn folder_receipt(receipt: &crate::modules::credential::folders::FolderMutationReceipt) -> Value {
    json!({"folderId":receipt.folder_id,"folderRevision":receipt.folder_revision,"vaultRevision":receipt.vault_revision,"affectedFolders":receipt.affected_folders,"affectedCredentials":receipt.affected_credentials,"affectedNotes":receipt.affected_notes})
}

fn tree_json(node: &FolderTreeNode) -> Value {
    json!({"folder":folder_json(&node.folder),"children":node.children.iter().map(tree_json).collect::<Vec<_>>()})
}

fn tag_json(tag: &TagDetails) -> Value {
    json!({"id":tag.id,"name":tag.name,"normalizedName":tag.normalized_name,"color":tag.color,"usageCount":tag.usage_count,"noteUsageCount":tag.note_usage_count,"revision":tag.revision,"createdAt":tag.created_at,"updatedAt":tag.updated_at})
}

fn tag_receipt(receipt: &crate::modules::credential::tags::TagMutationReceipt) -> Value {
    json!({"tagId":receipt.tag_id,"tagRevision":receipt.tag_revision,"vaultRevision":receipt.vault_revision,"affectedCredentials":receipt.affected_credentials,"affectedNotes":receipt.affected_notes})
}

fn note_json(note: &NoteMetadata) -> Value {
    json!({"id":note.id,"credentialId":note.credential_id,"folderId":note.folder_id,"title":note.title,"format":note.format,"sensitivity":note.sensitivity,"tags":note.tags,"tagIds":note.tag_ids,"pinned":note.pinned,"revision":note.revision,"createdAt":note.created_at,"updatedAt":note.updated_at})
}

fn note_receipt(receipt: &crate::modules::note::NoteMutationReceipt) -> Value {
    json!({"noteId":receipt.note_id,"noteRevision":receipt.note_revision,"vaultRevision":receipt.vault_revision})
}

fn note_history_json(entry: &NoteHistoryEntry) -> Value {
    json!({"versionId":entry.version_id,"sourceRevision":entry.source_revision,"createdAt":entry.created_at,"changeCategory":entry.change_category,"changeSummary":entry.change_summary,"changedFields":entry.changed_fields,"restoredFromVersion":entry.restored_from_version,"sensitivity":entry.sensitivity,"archivedAt":entry.archived_at})
}

fn bounded_reference(value: &str, field: &str) -> Result<(), IpcError> {
    bounded(value, 512, field)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FolderCreateTransport {
    vault_id: Option<String>,
    parent: Option<String>,
    name: String,
    description: Option<String>,
    icon: Option<String>,
    color: Option<String>,
    sort_order: Option<u32>,
}

#[tauri::command]
pub(crate) async fn folder_create(
    state: State<'_, DesktopOrganizationState>,
    request: FolderCreateTransport,
) -> Result<Value, IpcError> {
    bounded(&request.name, 256, "folder name")?;
    bounded_optional(request.parent.as_ref(), 512, "parent folder")?;
    let folders = state.folders.clone();
    blocking(move || {
        folders
            .create(CreateFolderRequest {
                vault_id: request.vault_id,
                parent: request.parent,
                name: request.name,
                description: request.description,
                icon: request.icon,
                color: request.color,
                sort_order: request.sort_order.unwrap_or(0),
            })
            .map(|receipt| folder_receipt(&receipt))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct VaultScopedTransport {
    vault_id: Option<String>,
}

#[tauri::command]
pub(crate) async fn folder_tree(
    state: State<'_, DesktopOrganizationState>,
    request: Option<VaultScopedTransport>,
) -> Result<Value, IpcError> {
    let folders = state.folders.clone();
    let vault = request.and_then(|r| r.vault_id);
    blocking(move || {
        folders
            .tree(vault.as_deref())
            .map(|tree| json!({"items":tree.iter().map(tree_json).collect::<Vec<_>>()}))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FolderListTransport {
    vault_id: Option<String>,
    parent: Option<String>,
    #[serde(default)]
    root: bool,
}

#[tauri::command]
pub(crate) async fn folder_list(
    state: State<'_, DesktopOrganizationState>,
    request: Option<FolderListTransport>,
) -> Result<Value, IpcError> {
    let folders = state.folders.clone();
    let request = request.unwrap_or(FolderListTransport {
        vault_id: None,
        parent: None,
        root: false,
    });
    blocking(move || {
        let parent = if request.root {
            Some(None)
        } else {
            request.parent.as_deref().map(Some)
        };
        folders
            .list(request.vault_id.as_deref(), parent)
            .map(|rows| json!({"items":rows.iter().map(folder_json).collect::<Vec<_>>()}))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FolderReferenceTransport {
    vault_id: Option<String>,
    reference: String,
}

#[tauri::command]
pub(crate) async fn folder_get(
    state: State<'_, DesktopOrganizationState>,
    request: FolderReferenceTransport,
) -> Result<Value, IpcError> {
    bounded_reference(&request.reference, "folder reference")?;
    let folders = state.folders.clone();
    blocking(move || {
        folders
            .get(request.vault_id.as_deref(), &request.reference)
            .map(|folder| folder_json(&folder))
            .map_err(credential_error)
    })
    .await
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FolderUpdateTransport {
    vault_id: Option<String>,
    reference: String,
    expected_revision: u64,
    name: Option<String>,
    description: Option<String>,
    #[serde(default)]
    clear_description: bool,
    icon: Option<String>,
    #[serde(default)]
    clear_icon: bool,
    color: Option<String>,
    #[serde(default)]
    clear_color: bool,
    sort_order: Option<u32>,
    parent: Option<String>,
    #[serde(default)]
    root: bool,
    #[serde(default)]
    move_parent: bool,
}

fn patch_string(value: Option<String>, clear: bool) -> MaskedUpdate<String> {
    if clear {
        MaskedUpdate::Clear
    } else {
        value.map_or(MaskedUpdate::Keep, MaskedUpdate::Replace)
    }
}

#[tauri::command]
pub(crate) async fn folder_update(
    state: State<'_, DesktopOrganizationState>,
    request: FolderUpdateTransport,
) -> Result<Value, IpcError> {
    bounded_reference(&request.reference, "folder reference")?;
    let folders = state.folders.clone();
    blocking(move || {
        if request.move_parent || request.root {
            folders
                .move_folder(
                    request.vault_id.as_deref(),
                    &request.reference,
                    request.expected_revision,
                    if request.root {
                        None
                    } else {
                        request.parent.as_deref()
                    },
                )
                .map(|receipt| folder_receipt(&receipt))
                .map_err(credential_error)
        } else {
            folders
                .update(UpdateFolderRequest {
                    vault_id: request.vault_id,
                    reference: request.reference,
                    expected_revision: request.expected_revision,
                    name: request
                        .name
                        .map_or(MaskedUpdate::Keep, MaskedUpdate::Replace),
                    description: patch_string(request.description, request.clear_description),
                    icon: patch_string(request.icon, request.clear_icon),
                    color: patch_string(request.color, request.clear_color),
                    sort_order: request
                        .sort_order
                        .map_or(MaskedUpdate::Keep, MaskedUpdate::Replace),
                })
                .map(|receipt| folder_receipt(&receipt))
                .map_err(credential_error)
        }
    })
    .await
}

#[tauri::command]
pub(crate) async fn folder_move(
    state: State<'_, DesktopOrganizationState>,
    request: FolderUpdateTransport,
) -> Result<Value, IpcError> {
    folder_update_inner(state, request, true).await
}

async fn folder_update_inner(
    state: State<'_, DesktopOrganizationState>,
    mut request: FolderUpdateTransport,
    force_move: bool,
) -> Result<Value, IpcError> {
    request.move_parent |= force_move;
    folder_update(state, request).await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FolderRemoveTransport {
    vault_id: Option<String>,
    reference: String,
    expected_revision: u64,
    strategy: String,
    #[serde(default)]
    confirmed: bool,
}

#[tauri::command]
pub(crate) async fn folder_remove(
    state: State<'_, DesktopOrganizationState>,
    request: FolderRemoveTransport,
) -> Result<Value, IpcError> {
    let folders = state.folders.clone();
    blocking(move || {
        let strategy = match request.strategy.as_str() {
            "empty" => crate::modules::credential::folders::FolderRemoveStrategy::Empty,
            "move-contents-to-parent" => {
                crate::modules::credential::folders::FolderRemoveStrategy::MoveContentsToParent
            }
            "move-contents-to-root" => {
                crate::modules::credential::folders::FolderRemoveStrategy::MoveContentsToRoot
            }
            "recursive" => crate::modules::credential::folders::FolderRemoveStrategy::Recursive,
            _ => {
                return Err(ipc_error_named(
                    "validation",
                    "folder removal strategy is unsupported",
                ));
            }
        };
        folders
            .remove(RemoveFolderRequest {
                vault_id: request.vault_id,
                reference: request.reference,
                expected_revision: request.expected_revision,
                strategy,
                confirmed: request.confirmed,
            })
            .map(|receipt| folder_receipt(&receipt))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CredentialMoveTransport {
    vault_id: Option<String>,
    references: Vec<ReferenceTransport>,
    target_folder: Option<String>,
    expected_revisions: Option<Vec<Option<u64>>>,
}

async fn credential_move_inner(
    folders: FolderService,
    request: CredentialMoveTransport,
) -> Result<Value, IpcError> {
    bounded_vec(&request.references, 100, "credential references")?;
    if request.references.is_empty() {
        return Err(ipc_error_named(
            "validation",
            "at least one credential reference is required",
        ));
    }
    blocking(move || {
        let references = request.references.into_iter().map(ReferenceTransport::into_reference).collect::<Result<Vec<_>, _>>()?;
        let expected = request.expected_revisions.unwrap_or_else(|| vec![None; references.len()]);
        folders.move_credentials(MoveCredentialsRequest { vault_id: request.vault_id, references, expected_revisions: expected, target_folder: request.target_folder })
            .map(|receipt| json!({"credentialIds":receipt.credential_ids,"vaultRevision":receipt.vault_revision})).map_err(credential_error)
    }).await
}

#[tauri::command]
pub(crate) async fn credential_move(
    state: State<'_, DesktopOrganizationState>,
    request: CredentialMoveTransport,
) -> Result<Value, IpcError> {
    if request.references.len() != 1 {
        return Err(ipc_error_named(
            "validation",
            "credential_move requires exactly one credential",
        ));
    }
    credential_move_inner(state.folders.clone(), request).await
}

#[tauri::command]
pub(crate) async fn credential_bulk_move(
    state: State<'_, DesktopOrganizationState>,
    request: CredentialMoveTransport,
) -> Result<Value, IpcError> {
    credential_move_inner(state.folders.clone(), request).await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TagCreateTransport {
    vault_id: Option<String>,
    name: String,
    color: Option<String>,
}

#[tauri::command]
pub(crate) async fn tag_create(
    state: State<'_, DesktopOrganizationState>,
    request: TagCreateTransport,
) -> Result<Value, IpcError> {
    bounded(&request.name, 128, "tag name")?;
    let tags = state.tags.clone();
    blocking(move || {
        tags.create(CreateTagRequest {
            vault_id: request.vault_id,
            name: request.name,
            color: request.color,
        })
        .map(|receipt| tag_receipt(&receipt))
        .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TagListTransport {
    vault_id: Option<String>,
    query: Option<String>,
}

#[tauri::command]
pub(crate) async fn tag_list(
    state: State<'_, DesktopOrganizationState>,
    request: Option<TagListTransport>,
) -> Result<Value, IpcError> {
    let tags = state.tags.clone();
    let request = request.unwrap_or(TagListTransport {
        vault_id: None,
        query: None,
    });
    blocking(move || {
        tags.list(request.vault_id.as_deref(), request.query.as_deref())
            .map(|rows| json!({"items":rows.iter().map(tag_json).collect::<Vec<_>>()}))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TagReferenceTransport {
    vault_id: Option<String>,
    reference: String,
}

#[tauri::command]
pub(crate) async fn tag_get(
    state: State<'_, DesktopOrganizationState>,
    request: TagReferenceTransport,
) -> Result<Value, IpcError> {
    let tags = state.tags.clone();
    blocking(move || {
        tags.get(request.vault_id.as_deref(), &request.reference)
            .map(|tag| tag_json(&tag))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TagUpdateTransport {
    vault_id: Option<String>,
    reference: String,
    expected_revision: u64,
    name: Option<String>,
    color: Option<String>,
    #[serde(default)]
    clear_color: bool,
}

#[tauri::command]
pub(crate) async fn tag_update(
    state: State<'_, DesktopOrganizationState>,
    request: TagUpdateTransport,
) -> Result<Value, IpcError> {
    let tags = state.tags.clone();
    blocking(move || {
        tags.update(UpdateTagRequest {
            vault_id: request.vault_id,
            reference: request.reference,
            expected_revision: request.expected_revision,
            name: request
                .name
                .map_or(MaskedUpdate::Keep, MaskedUpdate::Replace),
            color: patch_string(request.color, request.clear_color),
        })
        .map(|receipt| tag_receipt(&receipt))
        .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TagAssignmentTransport {
    vault_id: Option<String>,
    credential: ReferenceTransport,
    tags: Vec<String>,
    expected_revision: Option<u64>,
}

async fn tag_assignment(
    state: &State<'_, DesktopOrganizationState>,
    request: TagAssignmentTransport,
    assign: bool,
) -> Result<Value, IpcError> {
    bounded_vec(&request.tags, 100, "tags")?;
    if request.tags.is_empty() {
        return Err(ipc_error_named(
            "validation",
            "at least one tag is required",
        ));
    }
    let tags = state.tags.clone();
    blocking(move || {
        let credential = request.credential.into_reference()?;
        if assign {
            tags.assign(
                request.vault_id.as_deref(),
                &credential,
                request.expected_revision,
                &request.tags,
            )
        } else {
            tags.unassign(
                request.vault_id.as_deref(),
                &credential,
                request.expected_revision,
                &request.tags,
            )
        }
        .map(|receipt| tag_receipt(&receipt))
        .map_err(credential_error)
    })
    .await
}

#[tauri::command]
pub(crate) async fn tag_assign(
    state: State<'_, DesktopOrganizationState>,
    request: TagAssignmentTransport,
) -> Result<Value, IpcError> {
    tag_assignment(&state, request, true).await
}

#[tauri::command]
pub(crate) async fn tag_unassign(
    state: State<'_, DesktopOrganizationState>,
    request: TagAssignmentTransport,
) -> Result<Value, IpcError> {
    tag_assignment(&state, request, false).await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TagMergeTransport {
    vault_id: Option<String>,
    source: String,
    target: String,
    expected_revision: u64,
}

#[tauri::command]
pub(crate) async fn tag_merge(
    state: State<'_, DesktopOrganizationState>,
    request: TagMergeTransport,
) -> Result<Value, IpcError> {
    let tags = state.tags.clone();
    blocking(move || {
        tags.merge(
            request.vault_id.as_deref(),
            &request.source,
            &request.target,
            request.expected_revision,
        )
        .map(|receipt| tag_receipt(&receipt))
        .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TagRemoveTransport {
    vault_id: Option<String>,
    reference: String,
    expected_revision: u64,
    #[serde(default)]
    confirmed: bool,
}

#[tauri::command]
pub(crate) async fn tag_remove(
    state: State<'_, DesktopOrganizationState>,
    request: TagRemoveTransport,
) -> Result<Value, IpcError> {
    let tags = state.tags.clone();
    blocking(move || {
        tags.remove(
            request.vault_id.as_deref(),
            &request.reference,
            request.expected_revision,
            request.confirmed,
        )
        .map(|receipt| tag_receipt(&receipt))
        .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct NoteCreateTransport {
    vault_id: Option<String>,
    title: String,
    #[serde(deserialize_with = "super::tauri::deserialize_secret_string")]
    content: SecretString,
    format: Option<String>,
    sensitivity: Option<String>,
    credential: Option<ReferenceTransport>,
    folder: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    pinned: bool,
}

#[tauri::command]
pub(crate) async fn note_create(
    state: State<'_, DesktopOrganizationState>,
    request: NoteCreateTransport,
) -> Result<Value, IpcError> {
    bounded(&request.title, 256, "note title")?;
    bounded_vec(&request.tags, 100, "note tags")?;
    let notes = state.notes.clone();
    blocking(move || {
        notes
            .create(CreateNoteRequest {
                vault_id: request.vault_id,
                title: request.title,
                content: request.content,
                format: request
                    .format
                    .as_deref()
                    .map_or(Ok(NoteFormat::Plain), NoteFormat::parse)
                    .map_err(credential_error)?,
                sensitivity: request
                    .sensitivity
                    .as_deref()
                    .map_or(Ok(NoteSensitivity::Sensitive), NoteSensitivity::parse)
                    .map_err(credential_error)?,
                credential: request
                    .credential
                    .map(ReferenceTransport::into_reference)
                    .transpose()?,
                folder: request.folder,
                tags: request.tags,
                pinned: request.pinned,
            })
            .map(|receipt| note_receipt(&receipt))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct NoteListTransport {
    vault_id: Option<String>,
    credential: Option<ReferenceTransport>,
    folder: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    pinned_only: bool,
    query: Option<String>,
    #[serde(default)]
    include_archived: bool,
    limit: Option<u64>,
}

#[tauri::command]
pub(crate) async fn note_list(
    state: State<'_, DesktopOrganizationState>,
    request: Option<NoteListTransport>,
) -> Result<Value, IpcError> {
    let notes = state.notes.clone();
    let request = request.unwrap_or(NoteListTransport {
        vault_id: None,
        credential: None,
        folder: None,
        tags: vec![],
        pinned_only: false,
        query: None,
        include_archived: false,
        limit: None,
    });
    blocking(move || {
        notes
            .list(&ListNotesRequest {
                vault_id: request.vault_id,
                credential: request
                    .credential
                    .map(ReferenceTransport::into_reference)
                    .transpose()?,
                folder: request.folder,
                tags: request.tags,
                pinned_only: request.pinned_only,
                query: request.query,
                include_archived: request.include_archived,
                limit: usize::try_from(request.limit.unwrap_or(50))
                    .map_err(|_| ipc_error_named("validation", "note limit is outside bounds"))?,
            })
            .map(|rows| json!({"items":rows.iter().map(note_json).collect::<Vec<_>>()}))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct NoteReferenceTransport {
    vault_id: Option<String>,
    reference: String,
    credential: Option<ReferenceTransport>,
}

fn note_reference(request: &NoteReferenceTransport) -> Result<NoteReference, IpcError> {
    Ok(NoteReference {
        reference: request.reference.clone(),
        credential: request
            .credential
            .clone()
            .map(ReferenceTransport::into_reference)
            .transpose()?,
    })
}

#[tauri::command]
pub(crate) async fn note_get_metadata(
    state: State<'_, DesktopOrganizationState>,
    request: NoteReferenceTransport,
) -> Result<Value, IpcError> {
    bounded_reference(&request.reference, "note reference")?;
    let notes = state.notes.clone();
    blocking(move || {
        let reference = note_reference(&request)?;
        notes
            .get_metadata(request.vault_id.as_deref(), &reference)
            .map(|note| note_json(&note))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct NoteUpdateTransport {
    vault_id: Option<String>,
    reference: String,
    credential: Option<ReferenceTransport>,
    expected_revision: u64,
    title: Option<String>,
    #[serde(default, deserialize_with = "deserialize_optional_secret_string")]
    content: Option<SecretString>,
    format: Option<String>,
    sensitivity: Option<String>,
    folder: Option<String>,
    #[serde(default)]
    clear_folder: bool,
    tags: Option<Vec<String>>,
    #[serde(default)]
    clear_tags: bool,
    pinned: Option<bool>,
    #[serde(default)]
    confirm_sensitivity_downgrade: bool,
}

#[tauri::command]
pub(crate) async fn note_update(
    state: State<'_, DesktopOrganizationState>,
    request: NoteUpdateTransport,
) -> Result<Value, IpcError> {
    let notes = state.notes.clone();
    blocking(move || {
        let reference = note_reference(&NoteReferenceTransport {
            vault_id: request.vault_id.clone(),
            reference: request.reference.clone(),
            credential: request.credential.clone(),
        })?;
        notes
            .update(UpdateNoteRequest {
                vault_id: request.vault_id,
                reference,
                expected_revision: request.expected_revision,
                title: request
                    .title
                    .map_or(MaskedUpdate::Keep, MaskedUpdate::Replace),
                content: request
                    .content
                    .map_or(MaskedUpdate::Keep, MaskedUpdate::Replace),
                format: request
                    .format
                    .as_deref()
                    .map(NoteFormat::parse)
                    .transpose()
                    .map_err(credential_error)?
                    .map_or(MaskedUpdate::Keep, MaskedUpdate::Replace),
                sensitivity: request
                    .sensitivity
                    .as_deref()
                    .map(NoteSensitivity::parse)
                    .transpose()
                    .map_err(credential_error)?
                    .map_or(MaskedUpdate::Keep, MaskedUpdate::Replace),
                folder: patch_string(request.folder, request.clear_folder),
                tags: if request.clear_tags {
                    MaskedUpdate::Clear
                } else {
                    request
                        .tags
                        .map_or(MaskedUpdate::Keep, MaskedUpdate::Replace)
                },
                pinned: request
                    .pinned
                    .map_or(MaskedUpdate::Keep, MaskedUpdate::Replace),
                confirm_sensitivity_downgrade: request.confirm_sensitivity_downgrade,
            })
            .map(|receipt| note_receipt(&receipt))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct NoteRevealTransport {
    vault_id: Option<String>,
    reference: String,
    credential: Option<ReferenceTransport>,
    #[serde(default)]
    confirmed: bool,
    auto_clear_seconds: Option<u64>,
}

#[tauri::command]
pub(crate) async fn note_reveal_content(
    state: State<'_, DesktopOrganizationState>,
    request: NoteRevealTransport,
) -> Result<Value, IpcError> {
    let notes = state.notes.clone();
    blocking(move || {
        let reference = note_reference(&NoteReferenceTransport {
            vault_id: request.vault_id.clone(),
            reference: request.reference.clone(),
            credential: request.credential.clone(),
        })?;
        notes
            .reveal_content(request.vault_id.as_deref(), &reference, request.confirmed)
            .map(|content| json!({"content":content.expose_secret()}))
            .map_err(credential_error)
    })
    .await
}

#[tauri::command]
pub(crate) async fn note_copy_content(
    state: State<'_, DesktopOrganizationState>,
    request: NoteRevealTransport,
) -> Result<Value, IpcError> {
    let notes = state.notes.clone();
    blocking(move || {
        let reference = note_reference(&NoteReferenceTransport {
            vault_id: request.vault_id.clone(),
            reference: request.reference.clone(),
            credential: request.credential.clone(),
        })?;
        notes
            .copy_content(
                request.vault_id.as_deref(),
                &reference,
                request.confirmed,
                request.auto_clear_seconds,
            )
            .map(|()| json!({"copied":true}))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct NotePinTransport {
    vault_id: Option<String>,
    reference: String,
    credential: Option<ReferenceTransport>,
    pinned: bool,
}

async fn note_pin_inner(
    state: State<'_, DesktopOrganizationState>,
    request: NotePinTransport,
) -> Result<Value, IpcError> {
    let notes = state.notes.clone();
    blocking(move || {
        let reference = note_reference(&NoteReferenceTransport {
            vault_id: request.vault_id.clone(),
            reference: request.reference.clone(),
            credential: request.credential.clone(),
        })?;
        notes
            .pin(request.vault_id.as_deref(), &reference, request.pinned)
            .map(|receipt| note_receipt(&receipt))
            .map_err(credential_error)
    })
    .await
}

#[tauri::command]
pub(crate) async fn note_pin(
    state: State<'_, DesktopOrganizationState>,
    request: NotePinTransport,
) -> Result<Value, IpcError> {
    let mut request = request;
    request.pinned = true;
    note_pin_inner(state, request).await
}

#[tauri::command]
pub(crate) async fn note_unpin(
    state: State<'_, DesktopOrganizationState>,
    request: NotePinTransport,
) -> Result<Value, IpcError> {
    let mut request = request;
    request.pinned = false;
    note_pin_inner(state, request).await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct NoteRemoveTransport {
    vault_id: Option<String>,
    reference: String,
    credential: Option<ReferenceTransport>,
    expected_revision: u64,
    #[serde(default)]
    confirmed: bool,
}

#[tauri::command]
pub(crate) async fn note_remove(
    state: State<'_, DesktopOrganizationState>,
    request: NoteRemoveTransport,
) -> Result<Value, IpcError> {
    let notes = state.notes.clone();
    blocking(move || {
        let reference = note_reference(&NoteReferenceTransport {
            vault_id: request.vault_id.clone(),
            reference: request.reference.clone(),
            credential: request.credential.clone(),
        })?;
        notes
            .remove(
                request.vault_id.as_deref(),
                &reference,
                request.expected_revision,
                request.confirmed,
            )
            .map(|receipt| note_receipt(&receipt))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CredentialNotesTransport {
    vault_id: Option<String>,
    credential: ReferenceTransport,
}

#[tauri::command]
pub(crate) async fn note_list_for_credential(
    state: State<'_, DesktopOrganizationState>,
    request: CredentialNotesTransport,
) -> Result<Value, IpcError> {
    let notes = state.notes.clone();
    blocking(move || {
        let credential = request.credential.into_reference()?;
        notes
            .list_for_credential(request.vault_id.as_deref(), &credential)
            .map(|rows| json!({"items":rows.iter().map(note_json).collect::<Vec<_>>()}))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct NoteDuplicateTransport {
    vault_id: Option<String>,
    reference: String,
    credential: Option<ReferenceTransport>,
    title: Option<String>,
    #[serde(default)]
    confirmed: bool,
}

#[tauri::command]
pub(crate) async fn note_duplicate(
    state: State<'_, DesktopOrganizationState>,
    request: NoteDuplicateTransport,
) -> Result<Value, IpcError> {
    bounded_reference(&request.reference, "note reference")?;
    bounded_optional(request.title.as_ref(), 256, "copy title")?;
    let notes = state.notes.clone();
    blocking(move || {
        let reference = note_reference(&NoteReferenceTransport {
            vault_id: request.vault_id.clone(),
            reference: request.reference.clone(),
            credential: request.credential.clone(),
        })?;
        notes
            .duplicate(
                request.vault_id.as_deref(),
                &reference,
                request.title.as_deref(),
                request.confirmed,
            )
            .map(|receipt| note_receipt(&receipt))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct NoteHistoryListTransport {
    vault_id: Option<String>,
    reference: String,
    credential: Option<ReferenceTransport>,
    #[serde(default)]
    include_archived: bool,
    limit: Option<u64>,
}

#[tauri::command]
pub(crate) async fn note_history_list(
    state: State<'_, DesktopOrganizationState>,
    request: NoteHistoryListTransport,
) -> Result<Value, IpcError> {
    bounded_reference(&request.reference, "note reference")?;
    let notes = state.notes.clone();
    blocking(move || {
        let reference = note_reference(&NoteReferenceTransport {
            vault_id: request.vault_id.clone(),
            reference: request.reference.clone(),
            credential: request.credential.clone(),
        })?;
        notes
            .history_list(&NoteHistoryListRequest {
                vault_id: request.vault_id,
                reference,
                include_archived: request.include_archived,
                limit: usize::try_from(request.limit.unwrap_or(100)).map_err(|_| {
                    ipc_error_named("validation", "note history limit is outside bounds")
                })?,
            })
            .map(|rows| json!({"items":rows.iter().map(note_history_json).collect::<Vec<_>>()}))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct NoteHistoryVersionTransport {
    vault_id: Option<String>,
    reference: String,
    credential: Option<ReferenceTransport>,
    version_id: String,
    #[serde(default)]
    include_archived: bool,
    #[serde(default)]
    confirmed: bool,
}

#[tauri::command]
pub(crate) async fn note_history_reveal(
    state: State<'_, DesktopOrganizationState>,
    request: NoteHistoryVersionTransport,
) -> Result<Value, IpcError> {
    bounded_reference(&request.reference, "note reference")?;
    bounded(&request.version_id, 512, "history version id")?;
    let notes = state.notes.clone();
    blocking(move || {
        let reference = note_reference(&NoteReferenceTransport {
            vault_id: request.vault_id.clone(),
            reference: request.reference.clone(),
            credential: request.credential.clone(),
        })?;
        notes
            .history_reveal(&NoteHistoryVersionRequest {
                vault_id: request.vault_id,
                reference,
                version_id: request.version_id,
                include_archived: request.include_archived,
                confirmed: request.confirmed,
            })
            .map(|content| json!({"content":content.expose_secret()}))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct NoteHistoryRestoreTransport {
    vault_id: Option<String>,
    reference: String,
    credential: Option<ReferenceTransport>,
    version_id: String,
    expected_revision: u64,
    #[serde(default)]
    confirmed: bool,
    #[serde(default)]
    include_archived: bool,
}

#[tauri::command]
pub(crate) async fn note_history_restore(
    state: State<'_, DesktopOrganizationState>,
    request: NoteHistoryRestoreTransport,
) -> Result<Value, IpcError> {
    bounded_reference(&request.reference, "note reference")?;
    bounded(&request.version_id, 512, "history version id")?;
    let notes = state.notes.clone();
    blocking(move || {
        let reference = note_reference(&NoteReferenceTransport {
            vault_id: request.vault_id.clone(),
            reference: request.reference.clone(),
            credential: request.credential.clone(),
        })?;
        notes
            .history_restore(&NoteHistoryRestoreRequest {
                vault_id: request.vault_id,
                reference,
                version_id: request.version_id,
                expected_revision: request.expected_revision,
                confirmed: request.confirmed,
                include_archived: request.include_archived,
            })
            .map(|receipt| note_receipt(&receipt))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct NoteRestoreArchivedTransport {
    vault_id: Option<String>,
    reference: String,
    credential: Option<ReferenceTransport>,
    expected_revision: u64,
    #[serde(default)]
    confirmed: bool,
}

#[tauri::command]
pub(crate) async fn note_restore_archived(
    state: State<'_, DesktopOrganizationState>,
    request: NoteRestoreArchivedTransport,
) -> Result<Value, IpcError> {
    bounded_reference(&request.reference, "note reference")?;
    let notes = state.notes.clone();
    blocking(move || {
        let reference = note_reference(&NoteReferenceTransport {
            vault_id: request.vault_id.clone(),
            reference: request.reference.clone(),
            credential: request.credential.clone(),
        })?;
        notes
            .restore_archived(
                request.vault_id.as_deref(),
                &reference,
                request.expected_revision,
                request.confirmed,
            )
            .map(|receipt| note_receipt(&receipt))
            .map_err(credential_error)
    })
    .await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct NoteListArchivedTransport {
    vault_id: Option<String>,
    credential: Option<ReferenceTransport>,
    limit: Option<u64>,
}

#[tauri::command]
pub(crate) async fn note_list_archived(
    state: State<'_, DesktopOrganizationState>,
    request: Option<NoteListArchivedTransport>,
) -> Result<Value, IpcError> {
    let notes = state.notes.clone();
    let request = request.unwrap_or(NoteListArchivedTransport {
        vault_id: None,
        credential: None,
        limit: None,
    });
    blocking(move || {
        let credential = request
            .credential
            .map(ReferenceTransport::into_reference)
            .transpose()?;
        notes
            .list_archived(
                request.vault_id.as_deref(),
                credential.as_ref(),
                usize::try_from(request.limit.unwrap_or(50))
                    .map_err(|_| ipc_error_named("validation", "note limit is outside bounds"))?,
            )
            .map(|rows| json!({"items":rows.iter().map(note_json).collect::<Vec<_>>()}))
            .map_err(credential_error)
    })
    .await
}
