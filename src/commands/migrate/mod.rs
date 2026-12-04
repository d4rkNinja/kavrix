//! Command group for encrypted legacy organization migration.

pub(crate) mod apply;
pub(crate) mod preview;

use clap::ArgMatches;
use serde_json::{Value, json};

use crate::commands::support::credential::{
    credential_error, json_outcome, json_requested, text_outcome,
};
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::{AppError, ErrorCode};
use crate::modules::migration::{
    ConflictKind, ConflictSeverity, FolderSource, MigrationApplyReport, MigrationConflict,
    MigrationError, MigrationPreview, MigrationStatus, NoteSource, NoteTagDisposition,
    PlannedFolder, PlannedItem, PlannedNote, PlannedTag,
};
use crate::presentation::terminal::sanitize_control_text;

/// Builds this non-executing command group.
pub(crate) fn command() -> clap::Command {
    clap::Command::new("migrate")
        .about("Migrate encrypted legacy Context/Service organization to folders and managed tags.")
        .hide(false)
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(preview::command())
        .subcommand(apply::command())
}

fn migration_error(error: MigrationError) -> AppError {
    match error {
        MigrationError::Validation(message) => AppError::new(ErrorCode::UsageError, message),
        MigrationError::AlreadyMigrated => AppError::new(
            ErrorCode::UsageError,
            "legacy organization migration has already completed",
        ),
        MigrationError::ConfirmationRequired => AppError::new(
            ErrorCode::ConfirmationRequired,
            "explicit confirmation is required (pass --confirm)",
        ),
        MigrationError::BackupFailed => AppError::new(
            ErrorCode::DatastoreFailure,
            "verified migration backup could not be created; migration was not applied",
        ),
        MigrationError::VerificationFailed(message) => {
            AppError::new(ErrorCode::SecurityIntegrityFailure, message)
        }
        MigrationError::Credential(error) => credential_error(error),
    }
}

fn severity(value: ConflictSeverity) -> &'static str {
    match value {
        ConflictSeverity::Informational => "informational",
        ConflictSeverity::Warning => "warning",
        ConflictSeverity::Blocking => "blocking",
    }
}

fn kind(value: &ConflictKind) -> &'static str {
    match value {
        ConflictKind::MergedDuplicateContext => "mergedDuplicateContext",
        ConflictKind::MergedDuplicateGroup => "mergedDuplicateGroup",
        ConflictKind::ExistingFolderSuffixed => "existingFolderSuffixed",
        ConflictKind::LegacyNameAdjusted => "legacyNameAdjusted",
        ConflictKind::DuplicateTagMerged => "duplicateTagMerged",
        ConflictKind::ExistingTagReused => "existingTagReused",
        ConflictKind::ExistingFolderAssignmentReplaced => "existingFolderAssignmentReplaced",
        ConflictKind::MissingGroupSkippedToRoot => "missingGroupSkippedToRoot",
        ConflictKind::MissingContextSkippedToRoot => "missingContextSkippedToRoot",
        ConflictKind::InvalidLegacyTag => "invalidLegacyTag",
        ConflictKind::TagLimitExceeded => "tagLimitExceeded",
        ConflictKind::ResourceLimitExceeded => "resourceLimitExceeded",
        ConflictKind::MalformedLegacyNote => "malformedLegacyNote",
        ConflictKind::OversizedLegacyNote => "oversizedLegacyNote",
        ConflictKind::LegacyNoteTitleFallback => "legacyNoteTitleFallback",
        ConflictKind::LegacyNoteIdRemapped => "legacyNoteIdRemapped",
        ConflictKind::ItemNoteTagsMergedIntoCredential => "itemNoteTagsMergedIntoCredential",
        ConflictKind::DeletedCredentialNoteArchived => "deletedCredentialNoteArchived",
    }
}

fn conflict_json(conflict: &MigrationConflict) -> Value {
    json!({
        "kind": kind(&conflict.kind),
        "severity": severity(conflict.severity),
        "message": sanitize_control_text(&conflict.message),
        "resolution": sanitize_control_text(&conflict.resolution),
        "subject": conflict.subject.as_ref().map(|subject| sanitize_control_text(subject)),
    })
}

fn source(value: FolderSource) -> &'static str {
    match value {
        FolderSource::Context => "context",
        FolderSource::Group => "group",
    }
}

fn planned_folder_json(folder: &PlannedFolder) -> Value {
    json!({
        "key": folder.key,
        "parentKey": folder.parent_key,
        "source": source(folder.source),
        "legacyIds": folder.legacy_ids,
        "baseName": sanitize_control_text(&folder.base_name),
        "finalName": sanitize_control_text(&folder.final_name),
        "suffixed": folder.suffixed,
    })
}

fn planned_tag_json(tag: &PlannedTag) -> Value {
    json!({
        "normalizedName": sanitize_control_text(&tag.normalized_name),
        "displayName": sanitize_control_text(&tag.display_name),
        "existingId": tag.existing_id,
        "create": tag.create,
        "occurrences": tag.occurrences,
    })
}

fn planned_item_json(item: &PlannedItem) -> Value {
    json!({
        "itemId": item.item_id,
        "title": sanitize_control_text(&item.title),
        "targetFolderKey": item.target_folder_key,
        "targetPath": sanitize_control_text(&item.target_path),
        "derivedTagNames": item.derived_tag_names.iter().map(|tag| sanitize_control_text(tag)).collect::<Vec<_>>(),
        "inheritedGroupTagCount": item.inherited_group_tag_count,
        "embeddedNoteTagCount": item.embedded_note_tag_count,
        "existingFolderReplaced": item.existing_folder_replaced,
        "missingReference": item.missing_reference,
    })
}

fn note_source(value: NoteSource) -> &'static str {
    match value {
        NoteSource::Item => "item",
        NoteSource::Group => "group",
    }
}

fn note_tag_disposition(value: NoteTagDisposition) -> &'static str {
    match value {
        NoteTagDisposition::CredentialUnion => "credentialUnion",
        NoteTagDisposition::StandaloneNote => "standaloneNote",
    }
}

fn planned_note_json(note: &PlannedNote) -> Value {
    json!({
        "source": note_source(note.source),
        "ownerId": note.owner_id,
        "legacyIndex": note.legacy_index,
        "legacyId": sanitize_control_text(&note.legacy_id),
        "title": sanitize_control_text(&note.title),
        "contentBytes": note.content_bytes,
        "sensitivity": if note.sensitive { "sensitive" } else { "standard" },
        "pinned": note.pinned,
        "createdAt": note.created_at,
        "updatedAt": note.updated_at,
        "archivedAt": note.archived_at,
        "targetFolderKey": note.target_folder_key,
        "targetFolderPath": sanitize_control_text(&note.target_folder_path),
        "tagNames": note.tag_names.iter().map(|tag| sanitize_control_text(tag)).collect::<Vec<_>>(),
        "tagDisposition": note_tag_disposition(note.tag_disposition),
        "preserveLegacyId": note.preserve_legacy_id,
        "titleFallback": note.title_fallback,
        "archivedForDeletedCredential": note.archived_for_deleted_credential,
    })
}

fn preview_json(preview: &MigrationPreview) -> Value {
    let plan = preview.plan.as_ref().map(|plan| {
        json!({
            "sourceVersion": plan.source_version,
            "contextCount": plan.context_count,
            "groupCount": plan.group_count,
            "itemCount": plan.item_count,
            "noteCount": plan.notes.len(),
            "blocking": plan.blocking(),
            "folders": plan.folders.iter().map(planned_folder_json).collect::<Vec<_>>(),
            "tags": plan.tags.iter().map(planned_tag_json).collect::<Vec<_>>(),
            "items": plan.items.iter().map(planned_item_json).collect::<Vec<_>>(),
            "notes": plan.notes.iter().map(planned_note_json).collect::<Vec<_>>(),
            "conflicts": plan.conflicts.iter().map(conflict_json).collect::<Vec<_>>(),
        })
    });
    json!({
        "operation": "migration_dry_run",
        "status": match preview.status {
            MigrationStatus::Unmigrated => "unmigrated",
            MigrationStatus::AlreadyMigrated => "alreadyMigrated",
        },
        "payloadVersion": preview.payload_version,
        "resolutionRules": preview.resolution_rules.iter().map(|rule| sanitize_control_text(rule)).collect::<Vec<_>>(),
        "plan": plan,
    })
}

fn apply_json(report: &MigrationApplyReport) -> Value {
    json!({
        "operation": "migration_apply",
        "status": "complete",
        "backup": {
            "path": sanitize_control_text(&report.backup.path),
            "databaseId": report.backup.database_id,
            "vaultId": report.backup.vault_id,
            "databaseRevision": report.backup.database_revision,
            "vaultRevision": report.backup.vault_revision,
            "bytes": report.backup.bytes,
            "readbackVerified": report.backup.readback_verified,
        },
        "vaultRevision": report.vault_revision,
        "migration": {
            "version": report.migration.version,
            "rule": report.migration.rule,
            "status": report.migration.status,
            "sourceVersion": report.migration.source_version,
            "migratedAt": report.migration.migrated_at,
            "contextCount": report.migration.context_count,
            "groupCount": report.migration.group_count,
            "itemCount": report.migration.item_count,
            "createdFolderCount": report.migration.created_folder_count,
            "createdTagCount": report.migration.created_tag_count,
            "reusedTagCount": report.migration.reused_tag_count,
            "rootAssignedItemCount": report.migration.root_assigned_item_count,
        },
        "folders": report.folders.iter().map(|folder| json!({
            "key": folder.key,
            "id": folder.id,
            "parentId": folder.parent_id,
            "name": sanitize_control_text(&folder.name),
            "path": sanitize_control_text(&folder.path),
            "source": source(folder.source),
            "legacyIds": folder.legacy_ids,
        })).collect::<Vec<_>>(),
        "tags": report.tags.iter().map(|tag| json!({
            "normalizedName": sanitize_control_text(&tag.normalized_name),
            "displayName": sanitize_control_text(&tag.display_name),
            "id": tag.id,
            "created": tag.created,
        })).collect::<Vec<_>>(),
        "items": report.items.iter().map(|item| json!({
            "itemId": item.item_id,
            "folderId": item.folder_id,
            "tagIds": item.tag_ids,
            "rootAssigned": item.root_assigned,
        })).collect::<Vec<_>>(),
        "notes": report.notes.iter().map(|note| json!({
            "id": note.id,
            "legacyId": sanitize_control_text(&note.legacy_id),
            "source": note_source(note.source),
            "credentialId": note.credential_id,
            "folderId": note.folder_id,
            "title": sanitize_control_text(&note.title),
            "contentBytes": note.content_bytes,
            "sensitivity": note.sensitivity,
            "pinned": note.pinned,
            "archivedAt": note.archived_at,
            "tagIds": note.tag_ids,
            "createdAt": note.created_at,
            "updatedAt": note.updated_at,
        })).collect::<Vec<_>>(),
        "conflicts": report.conflicts.iter().map(conflict_json).collect::<Vec<_>>(),
        "verification": {
            "itemCountVerified": report.verification.item_count_verified,
            "itemIdsPreserved": report.verification.item_ids_preserved,
            "fieldCountsPreserved": report.verification.field_counts_preserved,
            "nonOrganizationMetadataPreserved": report.verification.non_organization_metadata_preserved,
            "folderAssignmentsVerified": report.verification.folder_assignments_verified,
            "tagAssignmentsVerified": report.verification.tag_assignments_verified,
            "plannedFoldersVerified": report.verification.planned_folders_verified,
            "plannedTagsVerified": report.verification.planned_tags_verified,
            "plannedNotesVerified": report.verification.planned_notes_verified,
            "embeddedNoteCountsPreserved": report.verification.embedded_note_counts_preserved,
            "markerPresent": report.verification.marker_present,
        },
    })
}

fn render_preview(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    preview: &MigrationPreview,
) -> Result<CommandOutcome, AppError> {
    if json_requested(matches, invocation.json_requested()) {
        return json_outcome(&preview_json(preview));
    }
    if preview.status == MigrationStatus::AlreadyMigrated {
        return Ok(text_outcome(
            "legacy organization migration has already completed\n",
        ));
    }
    let Some(plan) = &preview.plan else {
        return Err(AppError::internal("migration preview is missing its plan"));
    };
    let conflicts = plan.conflicts.len();
    let blocking = plan
        .conflicts
        .iter()
        .filter(|conflict| conflict.severity == ConflictSeverity::Blocking)
        .count();
    Ok(text_outcome(format!(
        "migration preview: {} contexts, {} groups, {} items, {} migratable embedded notes; {} folders and {} tag definitions planned; {} conflicts ({} blocking){}\n",
        plan.context_count,
        plan.group_count,
        plan.item_count,
        plan.notes.len(),
        plan.folders.len(),
        plan.tags.iter().filter(|tag| tag.create).count(),
        conflicts,
        blocking,
        if blocking == 0 {
            ""
        } else {
            "; apply will fail closed"
        }
    )))
}

fn render_apply(
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    report: &MigrationApplyReport,
) -> Result<CommandOutcome, AppError> {
    if json_requested(matches, invocation.json_requested()) {
        return json_outcome(&apply_json(report));
    }
    Ok(text_outcome(format!(
        "migration complete: backup verified at {}; {} folders created, {} tags created, {} items wired, {} secure notes migrated; post-migration verification passed ({} items, {} folder assignments, {} tag assignments, {} secure notes)\n",
        sanitize_control_text(&report.backup.path),
        report.folders.len(),
        report.tags.iter().filter(|tag| tag.created).count(),
        report.items.len(),
        report.notes.len(),
        report.verification.item_count_verified,
        report.verification.folder_assignments_verified,
        report.verification.tag_assignments_verified,
        report.verification.planned_notes_verified
    )))
}
