//! Presentation-only TUI state. No business rules live here; every mutation
//! is dispatched through the shared `CredentialService` in `app.rs`.

use std::cell::Cell;

use unicode_segmentation::UnicodeSegmentation;
use zeroize::Zeroizing;

use crate::modules::credential::domain::{
    CredentialDetails, CredentialField, CredentialFieldType, CredentialSummary, FieldOrigin,
    FieldValueState,
};
use crate::modules::credential::folders::FolderTreeNode;
use crate::modules::credential::service::{CredentialTemplateDetail, CredentialTemplateMetadata};
use crate::modules::credential::tags::TagDetails;
use crate::modules::key::{KeyOperationReceipt, KeyVerification};
use crate::modules::note::{NoteFormat, NoteMetadata};
use crate::modules::security::{SecurityInspection, SecurityVerification};
use crate::security::secrets::SecretString;

use super::note_editor::NoteTextEditor;
use super::transition::Transition;

/// Hard input bound matching the credential-domain name limit.
pub(crate) const MAX_NAME_CHARS: usize = 256;
/// Hard input bound matching the credential-domain field-value byte limit.
pub(crate) const MAX_VALUE_CHARS: usize = 65_536;
/// Convenience input bound matching the shared service description byte limit.
pub(crate) const MAX_DESCRIPTION_CHARS: usize = 512;
/// Hard input bound for the command-palette filter line.
pub(crate) const MAX_PALETTE_QUERY_CHARS: usize = 128;
/// Hard input bound matching the shared key-service destination path limit.
pub(crate) const MAX_KEY_PATH_CHARS: usize = 4096;
/// Credential list page size. The offset is always a multiple of this size.
pub(crate) const PAGE_SIZE: usize = 100;

/// Interaction mode of the credential manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Credential list has focus.
    Normal,
    /// The details/fields pane has focus.
    Details,
    /// The search input is being edited.
    Search,
    /// A create flow (template picker or field form) is active.
    Create,
    /// A confirmation or text-input dialog is active.
    ConfirmDialog,
    /// An authorized revealed value is displayed until cleared.
    RevealView,
    /// The help overlay is displayed.
    Help,
    /// The command palette overlay is active.
    Palette,
}

/// Purpose of a single-line text dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TextAction {
    /// New name for a duplicate operation.
    DuplicateName,
    /// Type-the-name confirmation for removal.
    RemoveConfirmation,
    /// Replacement value for the selected field.
    EditFieldValue,
    /// Key for a new custom field.
    AddFieldKey,
    /// Label for a new custom field.
    AddFieldLabel,
    /// Initial value for a new custom field.
    AddFieldValue,
    /// New display name for the selected credential.
    RenameCredential,
    /// New description for the selected credential.
    EditDescription,
    /// New display label for the selected custom field.
    RelabelField,
    /// Name for a new folder (created under the selected tree row or root).
    CreateFolder,
    /// New name for the selected folder.
    RenameFolder,
    /// New description for the selected folder.
    EditFolderDescription,
    /// Name for a new tag.
    CreateTag,
    /// New name for the selected tag.
    RenameTag,
    /// Title for a new secure note.
    NoteTitle,
    /// New title when renaming a note.
    RenameNote,
    /// Comma-separated tags for the selected standalone note.
    EditNoteTags,
    /// Protected destination path for a key copy or share-key workflow.
    KeyFlowDestinationPath,
    /// Current owner/key-file passphrase for a key workflow.
    KeyFlowCurrentPassphrase,
    /// New or share/destination passphrase for a key workflow.
    KeyFlowNewPassphrase,
    /// Confirmation of the new/share/destination passphrase.
    KeyFlowConfirmPassphrase,
    /// Name for a new project.
    ProjectCreateName,
    /// New display name for the selected project.
    ProjectRename,
    /// Description for the selected project.
    ProjectDescription,
    /// Name for a duplicated project.
    ProjectDuplicateName,
    /// Substring filter over the project list.
    ProjectFilter,
    /// Name for a new environment.
    EnvironmentCreateName,
    /// New display name for the selected environment.
    EnvironmentRename,
    /// Description for the selected environment.
    EnvironmentDescription,
    /// Name for a cloned environment.
    EnvironmentCloneName,
    /// Path to a `.env` file to import.
    DotenvPath,
    /// Pasted `.env` content to import (multiline, masked).
    DotenvContent,
    /// Name for a new environment variable.
    VariableName,
    /// New name for the selected variable.
    VariableRename,
    /// Replacement direct value for a variable (masked).
    VariableValue,
    /// Description for the selected variable.
    VariableDescription,
    /// Executable for the managed-run builder.
    RunExecutable,
    /// One argument appended to the managed-run builder.
    RunArgument,
    /// Working directory for the managed-run builder.
    RunWorkingDirectory,
    /// Timeout in seconds for the managed-run builder (0 disables).
    RunTimeout,
}

/// Action approved through an explicit confirmation dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConfirmAction {
    /// Reveal the selected sensitive field.
    RevealField,
    /// Copy the selected field to the OS clipboard.
    CopyField,
    /// Irreversibly clear the selected field's stored value.
    ClearFieldValue,
    /// Authorize copying all stored values into a new credential.
    DuplicateCredential,
    /// Confirm folder removal with the previously picked strategy.
    RemoveFolder,
    /// Confirm tag removal.
    RemoveTag,
    /// Confirm note removal.
    RemoveNote,
    /// Authorize revealing the selected note's content.
    RevealNote,
    /// Authorize copying the selected note's content to the clipboard.
    CopyNote,
    /// Authorize loading sensitive note content into the editor.
    EditNoteContent,
    /// Authorize authenticated passphrase rewrapping (not key rotation).
    ConfirmKeyPassphraseChange,
    /// Authorize creating another protected key with the same database authority.
    ConfirmKeyCopy,
    /// Authorize creating a whole-database share key.
    ConfirmKeyShare,
    /// Remove the selected project.
    RemoveProject,
    /// Remove the selected environment.
    RemoveEnvironment,
    /// Remove the selected environment variable.
    RemoveVariable,
    /// Run the managed command built in the run builder.
    RunExecution,
}

/// Single-line text input dialog with an optional mask.
/// The buffer zeroizes on drop because it may carry typed secrets.
#[derive(Debug)]
pub(crate) struct TextDialog {
    pub(crate) title: String,
    pub(crate) buffer: Zeroizing<String>,
    pub(crate) masked: bool,
    pub(crate) bound: usize,
    pub(crate) action: TextAction,
    /// Interaction mode to restore when the dialog is cancelled or submitted.
    pub(crate) return_mode: Mode,
    /// Byte offset of the insertion point, always on a grapheme boundary.
    pub(crate) cursor: usize,
}

impl TextDialog {
    /// Keeps the cursor inside the buffer and on a grapheme boundary.
    fn clamp_cursor(&mut self) {
        self.cursor = self.cursor.min(self.buffer.len());
        while self.cursor > 0 && !self.buffer.is_char_boundary(self.cursor) {
            self.cursor -= 1;
        }
    }

    /// Moves one grapheme left (`forward == false`) or right.
    pub(crate) fn move_cursor(&mut self, forward: bool) {
        self.clamp_cursor();
        if forward {
            if let Some(grapheme) = self.buffer[self.cursor..].graphemes(true).next() {
                self.cursor += grapheme.len();
            }
        } else if let Some((index, _)) = self.buffer[..self.cursor]
            .grapheme_indices(true)
            .next_back()
        {
            self.cursor = index;
        }
    }

    /// Moves the cursor to the start or end of the buffer.
    pub(crate) fn cursor_edge(&mut self, end: bool) {
        self.cursor = if end { self.buffer.len() } else { 0 };
    }

    /// Inserts a printable character at the cursor within the dialog bound.
    pub(crate) fn insert_char(&mut self, character: char) {
        self.clamp_cursor();
        if character.is_control() || self.buffer.len() + character.len_utf8() > self.bound {
            return;
        }
        self.buffer.insert(self.cursor, character);
        self.cursor += character.len_utf8();
    }

    /// Removes the grapheme before the cursor.
    pub(crate) fn backspace(&mut self) {
        self.clamp_cursor();
        if let Some((index, _)) = self.buffer[..self.cursor]
            .grapheme_indices(true)
            .next_back()
        {
            self.buffer.replace_range(index..self.cursor, "");
            self.cursor = index;
        }
    }

    /// Removes the grapheme after the cursor.
    pub(crate) fn delete(&mut self) {
        self.clamp_cursor();
        let next_len = self.buffer[self.cursor..]
            .graphemes(true)
            .next()
            .map(str::len);
        if let Some(length) = next_len {
            self.buffer
                .replace_range(self.cursor..self.cursor + length, "");
        }
    }
}

/// Explicit yes/no confirmation dialog.
#[derive(Debug)]
pub(crate) struct ConfirmDialog {
    pub(crate) title: String,
    pub(crate) lines: Vec<String>,
    pub(crate) action: ConfirmAction,
    /// Interaction mode to restore when the dialog is cancelled or completed.
    pub(crate) return_mode: Mode,
}

/// Field-type picker used by the add-custom-field flow.
#[derive(Debug)]
pub(crate) struct TypePicker {
    pub(crate) index: usize,
    /// Interaction mode to restore when the picker is cancelled or its chain
    /// completes, captured from the dialog step that opened it.
    pub(crate) return_mode: Mode,
}

/// Active modal dialog. Only one dialog is visible at a time.
#[derive(Debug)]
pub(crate) enum Dialog {
    /// Single-line text entry.
    Text(TextDialog),
    /// Explicit approve/cancel confirmation.
    Confirm(ConfirmDialog),
    /// Custom-field type selection.
    TypePicker(TypePicker),
    /// Generic row picker for folder/tag/strategy selection.
    ListPicker(ListPicker),
    /// Multiline text entry over the shared grapheme-safe editor.
    Multiline(MultilineDialog),
    /// Multiline secure-note editor. Boxed: the editor state is large
    /// (viewport, undo/redo deques) and other dialog variants must not pay
    /// for it in every move of the enum.
    NoteEditor(Box<NoteEditor>),
}

/// A dispatchable TUI action. Key handlers and command-palette rows both map
/// onto these variants, so every palette row invokes exactly the same action
/// path as its keybinding; there are no palette-only fake actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TuiAction {
    /// Quit the application.
    Quit,
    /// Lock the session and exit.
    LockAndExit,
    /// Open the help overlay.
    ShowHelp,
    /// Focus the credential search input.
    StartSearch,
    /// Re-read the list and details from the service.
    RefreshList,
    /// Start the template-picker create flow.
    CreateCredential,
    /// Rename the selected credential.
    RenameCredential,
    /// Edit the selected credential's description.
    EditDescription,
    /// Duplicate the selected credential (explicit authorization chain).
    DuplicateCredential,
    /// Remove the selected credential (type-the-name confirmation).
    RemoveCredential,
    /// Add a custom field to the selected credential.
    AddCustomField,
    /// Replace the selected field's value.
    EditFieldValue,
    /// Clear the selected field's stored value.
    ClearFieldValue,
    /// Relabel the selected custom field.
    RelabelField,
    /// Reveal the selected field's value.
    RevealField,
    /// Copy the selected field's value to the clipboard.
    CopyField,
    /// Show the next page of credentials.
    NextPage,
    /// Show the previous page of credentials.
    PrevPage,
    /// Cycle focus across tree/list/details panes.
    CyclePane,
    /// Cycle focus backwards (Shift-Tab).
    CyclePaneBack,
    /// Toggle between credentials and notes views.
    ToggleNotesView,
    /// Toggle the projects workspace view.
    ToggleProjectsView,
    /// Create a folder under the selected tree row (or vault root).
    CreateFolder,
    /// Rename the selected folder.
    RenameFolder,
    /// Edit the selected folder description.
    EditFolderDescription,
    /// Move the selected folder to a new parent.
    MoveFolder,
    /// Remove the selected folder with an explicit content strategy.
    RemoveFolder,
    /// Move marked or selected credentials into a folder.
    MoveCredentialsToFolder,
    /// Move marked or selected credentials back to the vault root.
    MoveCredentialsToRoot,
    /// Apply the selected tree row as the credential folder filter.
    FilterByFolder,
    /// Show only credentials without a folder.
    FilterUnfiled,
    /// Clear folder/tag credential filters.
    ClearOrgFilter,
    /// Toggle a mark on the selected credential for bulk operations.
    ToggleMark,
    /// Clear all credential marks.
    ClearMarks,
    /// Create a tag.
    CreateTag,
    /// Rename a tag.
    RenameTag,
    /// Remove a tag.
    RemoveTag,
    /// Assign a tag to the selected credential.
    AssignTag,
    /// Unassign a tag from the selected credential.
    UnassignTag,
    /// Add a tag to the credential filter.
    AddTagFilter,
    /// Toggle match-any versus match-all tag filtering.
    ToggleTagMatch,
    /// Merge one tag into another.
    MergeTags,
    /// Create a standalone secure note.
    CreateNote,
    /// Create a note attached to the selected credential.
    CreateAttachedNote,
    /// Edit the selected note's content.
    EditNote,
    /// Rename the selected note.
    RenameNote,
    /// Reveal the selected note's content.
    RevealNote,
    /// Copy the selected note's content.
    CopyNote,
    /// Pin or unpin the selected note.
    ToggleNotePin,
    /// Remove the selected note.
    RemoveNote,
    /// Assign the selected standalone note to a folder.
    AssignNoteFolder,
    /// Edit the selected standalone note's tags.
    EditNoteTags,
    /// Show only notes attached to the selected credential.
    ViewCredentialNotes,
    /// Clear the attached-credential note filter.
    ClearNoteFilter,
    /// Open the security and key-management view.
    OpenSecurityView,
    /// Return from the security view to its originating content view.
    CloseSecurityView,
    /// Reload the read-only security inspection.
    RefreshSecurity,
    /// Show or hide technical cryptographic details on the security view.
    ToggleSecurityDetails,
    /// Verify the protected key file and database binding with a passphrase.
    VerifyKeyFile,
    /// Run the full authenticated security/integrity verification.
    VerifyIntegrity,
    /// Change the passphrase protecting the owner key file.
    ChangeKeyPassphrase,
    /// Create another protected copy of the owner key.
    CopyProtectedKey,
    /// Create a whole-database share key with one-time bootstrap material.
    CreateShareKey,
    /// Switch to the credentials top-level mode.
    SwitchToCredentialsMode,
    /// Switch to the projects top-level mode.
    SwitchToProjectsMode,
    /// Open the dashboard belonging to the active workspace.
    OpenDashboard,
    /// Switch to the secure notes view.
    SwitchToNotesMode,
    /// Open the shared usage/observability view.
    OpenUsageView,
    /// Focus the folder tree inside the credentials workspace.
    SwitchToFolders,
    /// Open the reusable tag inventory inside the credentials workspace.
    SwitchToTags,
}

/// One static command-palette row. Titles and keywords are trusted static
/// text; they never embed credential names or other untrusted content.
pub(crate) struct PaletteEntry {
    /// Action dispatched when the row is invoked.
    pub(crate) action: TuiAction,
    /// Human-readable row label.
    pub(crate) title: &'static str,
    /// Additional lowercase search terms for filtering.
    pub(crate) keywords: &'static str,
    /// Keybinding hint rendered beside the row.
    pub(crate) key_hint: &'static str,
}

/// Static palette rows in display order. Availability is computed per state;
/// rows whose action cannot run in the current context are not offered.
pub(crate) const PALETTE_ENTRIES: &[PaletteEntry] = &[
    PaletteEntry {
        action: TuiAction::SwitchToCredentialsMode,
        title: "Switch to credentials mode",
        keywords: "mode workspace vault credentials",
        key_hint: "1",
    },
    PaletteEntry {
        action: TuiAction::SwitchToProjectsMode,
        title: "Switch to projects mode",
        keywords: "mode workspace projects environments",
        key_hint: "2",
    },
    PaletteEntry {
        action: TuiAction::OpenDashboard,
        title: "Open workspace dashboard",
        keywords: "dashboard metrics analytics activity overview",
        key_hint: "7",
    },
    PaletteEntry {
        action: TuiAction::SwitchToNotesMode,
        title: "Switch to secure notes",
        keywords: "mode workspace notes",
        key_hint: "3",
    },
    PaletteEntry {
        action: TuiAction::OpenUsageView,
        title: "Open usage and executions",
        keywords: "usage activity executions events history",
        key_hint: "4",
    },
    PaletteEntry {
        action: TuiAction::CreateCredential,
        title: "Create new credential",
        keywords: "new add template",
        key_hint: "n",
    },
    PaletteEntry {
        action: TuiAction::StartSearch,
        title: "Search credentials",
        keywords: "filter find /",
        key_hint: "/",
    },
    PaletteEntry {
        action: TuiAction::RefreshList,
        title: "Refresh credential list",
        keywords: "reload reread",
        key_hint: "R",
    },
    PaletteEntry {
        action: TuiAction::OpenSecurityView,
        title: "Open security and key management",
        keywords: "security keys crypto status verify passphrase share",
        key_hint: "S",
    },
    PaletteEntry {
        action: TuiAction::CloseSecurityView,
        title: "Back to previous view",
        keywords: "security close back credentials notes",
        key_hint: "Esc",
    },
    PaletteEntry {
        action: TuiAction::RefreshSecurity,
        title: "Refresh security status",
        keywords: "security reload inspect status",
        key_hint: "R",
    },
    PaletteEntry {
        action: TuiAction::ToggleSecurityDetails,
        title: "Toggle technical security details",
        keywords: "security crypto kdf identifiers advanced disclosure",
        key_hint: "d",
    },
    PaletteEntry {
        action: TuiAction::VerifyIntegrity,
        title: "Verify security and database integrity",
        keywords: "security verify integrity anchor vaults",
        key_hint: "v",
    },
    PaletteEntry {
        action: TuiAction::VerifyKeyFile,
        title: "Verify protected key file",
        keywords: "key verify passphrase binding",
        key_hint: "V",
    },
    PaletteEntry {
        action: TuiAction::ChangeKeyPassphrase,
        title: "Change key passphrase",
        keywords: "key passphrase rewrap rotate warning",
        key_hint: "c",
    },
    PaletteEntry {
        action: TuiAction::CopyProtectedKey,
        title: "Copy protected key",
        keywords: "key copy destination protected authority",
        key_hint: "p",
    },
    PaletteEntry {
        action: TuiAction::CreateShareKey,
        title: "Create whole-database share key",
        keywords: "key share bootstrap whole database warning",
        key_hint: "s",
    },
    PaletteEntry {
        action: TuiAction::RenameCredential,
        title: "Rename credential",
        keywords: "move mv name",
        key_hint: "m",
    },
    PaletteEntry {
        action: TuiAction::EditDescription,
        title: "Edit credential description",
        keywords: "metadata info notes subtitle",
        key_hint: "i",
    },
    PaletteEntry {
        action: TuiAction::DuplicateCredential,
        title: "Duplicate credential",
        keywords: "copy clone",
        key_hint: "d",
    },
    PaletteEntry {
        action: TuiAction::RemoveCredential,
        title: "Remove credential",
        keywords: "delete trash tombstone",
        key_hint: "D",
    },
    PaletteEntry {
        action: TuiAction::AddCustomField,
        title: "Add custom field",
        keywords: "new field",
        key_hint: "a",
    },
    PaletteEntry {
        action: TuiAction::RelabelField,
        title: "Relabel custom field",
        keywords: "rename label",
        key_hint: "l",
    },
    PaletteEntry {
        action: TuiAction::EditFieldValue,
        title: "Edit field value",
        keywords: "replace update secret",
        key_hint: "e",
    },
    PaletteEntry {
        action: TuiAction::ClearFieldValue,
        title: "Clear field value",
        keywords: "empty unset",
        key_hint: "x",
    },
    PaletteEntry {
        action: TuiAction::RevealField,
        title: "Reveal field value",
        keywords: "show plaintext unmask",
        key_hint: "r",
    },
    PaletteEntry {
        action: TuiAction::CopyField,
        title: "Copy field to clipboard",
        keywords: "paste",
        key_hint: "c",
    },
    PaletteEntry {
        action: TuiAction::PrevPage,
        title: "Previous page of credentials",
        keywords: "pageup back paging",
        key_hint: "[",
    },
    PaletteEntry {
        action: TuiAction::NextPage,
        title: "Next page of credentials",
        keywords: "pagedown forward paging",
        key_hint: "]",
    },
    PaletteEntry {
        action: TuiAction::LockAndExit,
        title: "Lock vault and exit",
        keywords: "close secure",
        key_hint: "L",
    },
    PaletteEntry {
        action: TuiAction::Quit,
        title: "Quit",
        keywords: "exit close",
        key_hint: "q",
    },
    PaletteEntry {
        action: TuiAction::ShowHelp,
        title: "Show help",
        keywords: "keys keybindings documentation",
        key_hint: "?",
    },
    PaletteEntry {
        action: TuiAction::CyclePane,
        title: "Focus next pane",
        keywords: "tab tree details focus",
        key_hint: "b",
    },
    PaletteEntry {
        action: TuiAction::ToggleNotesView,
        title: "Toggle secure notes view",
        keywords: "notes switch view",
        key_hint: "N",
    },
    PaletteEntry {
        action: TuiAction::CreateFolder,
        title: "Create folder",
        keywords: "new folder organize",
        key_hint: "F",
    },
    PaletteEntry {
        action: TuiAction::RenameFolder,
        title: "Rename folder",
        keywords: "folder rename",
        key_hint: "w",
    },
    PaletteEntry {
        action: TuiAction::EditFolderDescription,
        title: "Edit folder description",
        keywords: "folder metadata",
        key_hint: "E",
    },
    PaletteEntry {
        action: TuiAction::MoveFolder,
        title: "Move folder to new parent",
        keywords: "folder move reparent",
        key_hint: "B",
    },
    PaletteEntry {
        action: TuiAction::RemoveFolder,
        title: "Remove folder",
        keywords: "folder delete remove",
        key_hint: "X",
    },
    PaletteEntry {
        action: TuiAction::MoveCredentialsToFolder,
        title: "Move credentials to folder",
        keywords: "organize file move bulk",
        key_hint: "M",
    },
    PaletteEntry {
        action: TuiAction::MoveCredentialsToRoot,
        title: "Move credentials to vault root",
        keywords: "unfile organize root",
        key_hint: "O",
    },
    PaletteEntry {
        action: TuiAction::FilterByFolder,
        title: "Filter credentials by folder",
        keywords: "tree filter folder",
        key_hint: "Enter",
    },
    PaletteEntry {
        action: TuiAction::FilterUnfiled,
        title: "Show unfiled credentials",
        keywords: "root no folder filter",
        key_hint: "U",
    },
    PaletteEntry {
        action: TuiAction::ClearOrgFilter,
        title: "Clear organization filters",
        keywords: "reset filter all",
        key_hint: "u",
    },
    PaletteEntry {
        action: TuiAction::ToggleMark,
        title: "Mark credential for bulk operation",
        keywords: "select bulk mark",
        key_hint: "v",
    },
    PaletteEntry {
        action: TuiAction::ClearMarks,
        title: "Clear bulk marks",
        keywords: "unselect deselect",
        key_hint: "V",
    },
    PaletteEntry {
        action: TuiAction::CreateTag,
        title: "Create tag",
        keywords: "new tag label",
        key_hint: "C",
    },
    PaletteEntry {
        action: TuiAction::RenameTag,
        title: "Rename tag",
        keywords: "tag rename",
        key_hint: "W",
    },
    PaletteEntry {
        action: TuiAction::RemoveTag,
        title: "Remove tag",
        keywords: "tag delete remove",
        key_hint: "x",
    },
    PaletteEntry {
        action: TuiAction::AssignTag,
        title: "Assign tag to credential",
        keywords: "tag label attach",
        key_hint: "A",
    },
    PaletteEntry {
        action: TuiAction::UnassignTag,
        title: "Unassign tag from credential",
        keywords: "tag detach remove",
        key_hint: "z",
    },
    PaletteEntry {
        action: TuiAction::AddTagFilter,
        title: "Filter credentials by tag",
        keywords: "tag filter search",
        key_hint: "T",
    },
    PaletteEntry {
        action: TuiAction::ToggleTagMatch,
        title: "Toggle match-any versus match-all tags",
        keywords: "filter any all mode",
        key_hint: "a",
    },
    PaletteEntry {
        action: TuiAction::MergeTags,
        title: "Merge two tags",
        keywords: "tag merge deduplicate",
        key_hint: "y",
    },
    PaletteEntry {
        action: TuiAction::CreateNote,
        title: "Create secure note",
        keywords: "new note standalone",
        key_hint: "n",
    },
    PaletteEntry {
        action: TuiAction::CreateAttachedNote,
        title: "Create note attached to credential",
        keywords: "new note attach credential",
        key_hint: "Y",
    },
    PaletteEntry {
        action: TuiAction::EditNote,
        title: "Edit note content",
        keywords: "note edit update",
        key_hint: "e",
    },
    PaletteEntry {
        action: TuiAction::RenameNote,
        title: "Rename note",
        keywords: "note title rename",
        key_hint: "m",
    },
    PaletteEntry {
        action: TuiAction::RevealNote,
        title: "Reveal note content",
        keywords: "note show plaintext unmask",
        key_hint: "r",
    },
    PaletteEntry {
        action: TuiAction::CopyNote,
        title: "Copy note content",
        keywords: "note clipboard paste",
        key_hint: "c",
    },
    PaletteEntry {
        action: TuiAction::ToggleNotePin,
        title: "Pin or unpin note",
        keywords: "note pin favorite",
        key_hint: "p",
    },
    PaletteEntry {
        action: TuiAction::RemoveNote,
        title: "Remove note",
        keywords: "note delete archive",
        key_hint: "D",
    },
    PaletteEntry {
        action: TuiAction::AssignNoteFolder,
        title: "Assign note to folder",
        keywords: "note folder organize",
        key_hint: "o",
    },
    PaletteEntry {
        action: TuiAction::EditNoteTags,
        title: "Edit note tags",
        keywords: "note tags labels",
        key_hint: "t",
    },
    PaletteEntry {
        action: TuiAction::ViewCredentialNotes,
        title: "Show notes attached to credential",
        keywords: "notes credential filter attached",
        key_hint: "Z",
    },
    PaletteEntry {
        action: TuiAction::ClearNoteFilter,
        title: "Show all notes",
        keywords: "notes clear filter",
        key_hint: "u",
    },
];

/// Command-palette overlay state.
#[derive(Debug)]
pub(crate) struct PaletteState {
    /// Filter text typed by the operator.
    pub(crate) query: String,
    /// Highlighted row within the filtered list.
    pub(crate) index: usize,
    /// Interaction mode to restore when the palette closes or dispatches.
    pub(crate) return_mode: Mode,
}

/// Relabeling is only meaningful for inline custom fields. Template-owned
/// labels belong to the shared immutable template schema; the shared service
/// enforces this authoritatively and this helper is interface convenience
/// only, so the details pane can surface the unsupported status before the
/// operator types a replacement label.
#[must_use]
pub(crate) fn relabel_supported(field: &CredentialField) -> bool {
    field.origin == FieldOrigin::Custom
}

/// Largest valid page start for `total` items, or zero for an empty result.
/// An in-range offset is returned unchanged.
#[must_use]
pub(crate) fn clamp_offset(offset: usize, total: usize, limit: usize) -> usize {
    if total == 0 || limit == 0 {
        return 0;
    }
    if offset < total {
        return offset;
    }
    (total - 1) / limit * limit
}

/// Offset of the next page when one exists.
#[must_use]
pub(crate) fn next_page_offset(offset: usize, total: usize, limit: usize) -> Option<usize> {
    let next = offset.checked_add(limit)?;
    (next < total).then_some(next)
}

/// Offset of the previous page when one exists.
#[must_use]
pub(crate) fn prev_page_offset(offset: usize, limit: usize) -> Option<usize> {
    (offset > 0).then(|| offset.saturating_sub(limit))
}

/// Whether an action can run in the current presentation context. This is
/// interface convenience only; the shared service remains the authority for
/// every business, validation, and authorization decision.
#[allow(clippy::too_many_lines)] // One flat context table; every action needs an explicit gate.
#[must_use]
pub(crate) fn action_available(state: &AppState, action: TuiAction) -> bool {
    let details_focused = state.effective_mode() == Mode::Details;
    match action {
        TuiAction::Quit
        | TuiAction::LockAndExit
        | TuiAction::ShowHelp
        | TuiAction::OpenDashboard => true,
        TuiAction::SwitchToCredentialsMode => state.needs_credentials_reset(),
        TuiAction::SwitchToProjectsMode => state.org.view != View::Projects,
        TuiAction::SwitchToNotesMode => state.org.view != View::Notes,
        TuiAction::SwitchToFolders => {
            state.org.view != View::Credentials || state.org.pane != Pane::Tree
        }
        TuiAction::SwitchToTags => state.org.view != View::Tags,
        TuiAction::OpenUsageView => state.org.view != View::Usage,
        TuiAction::CloseSecurityView
        | TuiAction::RefreshSecurity
        | TuiAction::ToggleSecurityDetails
        | TuiAction::VerifyIntegrity
        | TuiAction::VerifyKeyFile
        | TuiAction::ChangeKeyPassphrase
        | TuiAction::CopyProtectedKey
        | TuiAction::CreateShareKey => state.org.view == View::Security,
        TuiAction::OpenSecurityView
        | TuiAction::StartSearch
        | TuiAction::RefreshList
        | TuiAction::CreateCredential
        | TuiAction::CyclePane
        | TuiAction::CyclePaneBack
        | TuiAction::ToggleNotesView
        | TuiAction::ToggleProjectsView
        | TuiAction::CreateNote => state.org.view != View::Security,
        TuiAction::NextPage => {
            state.org.view != View::Security
                && next_page_offset(state.offset, state.total, PAGE_SIZE).is_some()
        }
        TuiAction::PrevPage => {
            state.org.view != View::Security && prev_page_offset(state.offset, PAGE_SIZE).is_some()
        }
        TuiAction::RenameCredential
        | TuiAction::EditDescription
        | TuiAction::DuplicateCredential
        | TuiAction::RemoveCredential => {
            state.org.view != View::Security && state.selected_summary().is_some()
        }
        TuiAction::AddCustomField => details_focused && state.details.is_some(),
        TuiAction::EditFieldValue
        | TuiAction::ClearFieldValue
        | TuiAction::RelabelField
        | TuiAction::RevealField
        | TuiAction::CopyField => {
            details_focused
                && state.org.view == View::Credentials
                && state.selected_field().is_some()
        }

        TuiAction::FilterByFolder
        | TuiAction::ClearOrgFilter
        | TuiAction::FilterUnfiled
        | TuiAction::CreateFolder => state.org.view == View::Credentials,
        TuiAction::CreateTag | TuiAction::AddTagFilter | TuiAction::ToggleTagMatch => {
            state.org.view.is_tag_surface()
        }
        TuiAction::ToggleMark
        | TuiAction::ClearMarks
        | TuiAction::AssignTag
        | TuiAction::UnassignTag
        | TuiAction::CreateAttachedNote
        | TuiAction::ViewCredentialNotes => {
            state.org.view == View::Credentials && state.selected_summary().is_some()
        }
        TuiAction::RenameFolder
        | TuiAction::EditFolderDescription
        | TuiAction::MoveFolder
        | TuiAction::RemoveFolder => {
            state.org.view == View::Credentials && state.org.selected_row().is_some()
        }
        TuiAction::MoveCredentialsToFolder | TuiAction::MoveCredentialsToRoot => {
            state.org.view == View::Credentials
                && (state.selected_summary().is_some() || !state.org.marks.is_empty())
        }
        TuiAction::RenameTag | TuiAction::RemoveTag | TuiAction::MergeTags => {
            state.org.view.is_tag_surface() && !state.org.tags.is_empty()
        }
        TuiAction::ClearNoteFilter => {
            state.org.view == View::Notes && state.org.note_credential_filter.is_some()
        }
        TuiAction::EditNote
        | TuiAction::RenameNote
        | TuiAction::RevealNote
        | TuiAction::CopyNote
        | TuiAction::ToggleNotePin
        | TuiAction::RemoveNote => {
            state.org.view == View::Notes && state.org.selected_note().is_some()
        }
        TuiAction::AssignNoteFolder | TuiAction::EditNoteTags => {
            state.org.view == View::Notes
                && state
                    .org
                    .selected_note()
                    .is_some_and(|note| note.credential_id.is_none())
        }
    }
}

/// Palette rows currently offered for the state, in static display order.
#[must_use]
pub(crate) fn palette_entries(state: &AppState) -> Vec<&'static PaletteEntry> {
    PALETTE_ENTRIES
        .iter()
        .filter(|entry| action_available(state, entry.action))
        .collect()
}

/// Case-insensitive substring filter over palette rows. An empty query keeps
/// every row. Matching covers the title and the static keyword list.
#[must_use]
pub(crate) fn filter_palette<'a>(
    entries: &[&'a PaletteEntry],
    query: &str,
) -> Vec<&'a PaletteEntry> {
    if query.is_empty() {
        return entries.to_vec();
    }
    let needle = query.to_lowercase();
    entries
        .iter()
        .copied()
        .filter(|entry| {
            entry.title.to_lowercase().contains(&needle) || entry.keywords.contains(&needle)
        })
        .collect()
}

/// Stage of the credential-create flow.
#[derive(Debug)]
pub(crate) enum CreateFlow {
    /// Built-in template picker.
    PickTemplate {
        /// Highlighted template row.
        index: usize,
        /// Available templates from `list_templates`.
        templates: Vec<CredentialTemplateMetadata>,
    },
    /// Field form for the selected template.
    FillForm(CreateForm),
}

/// One editable entry in the create form.
/// The buffer zeroizes on drop because it may carry typed secrets.
#[derive(Debug)]
pub(crate) struct FormEntry {
    pub(crate) key: String,
    pub(crate) label: String,
    pub(crate) required: bool,
    pub(crate) sensitive: bool,
    pub(crate) field_type: CredentialFieldType,
    pub(crate) buffer: Zeroizing<String>,
}

/// Create form iterating the template fields.
#[derive(Debug)]
pub(crate) struct CreateForm {
    pub(crate) template: CredentialTemplateDetail,
    pub(crate) name: String,
    pub(crate) entries: Vec<FormEntry>,
    /// `usize::MAX` selects the credential-name row; otherwise a field index.
    pub(crate) focus: usize,
}

impl CreateForm {
    /// Name row focus sentinel.
    pub(crate) const NAME_ROW: usize = usize::MAX;

    /// Builds the form from a template detail; required fields first in schema order.
    pub(crate) fn new(template: CredentialTemplateDetail) -> Self {
        let entries = template
            .fields
            .iter()
            .map(|field| FormEntry {
                key: field.key.clone(),
                label: field.label.clone(),
                required: field.required,
                sensitive: field.sensitive,
                field_type: CredentialFieldType::from_legacy_wire_name(&field.field_type)
                    .unwrap_or(CredentialFieldType::Text),
                buffer: Zeroizing::default(),
            })
            .collect();
        Self {
            template,
            name: String::new(),
            entries,
            focus: Self::NAME_ROW,
        }
    }
}

/// Revealed plaintext held only while the reveal overlay is visible.
/// `SecretString` keeps `Debug` redacted.
#[derive(Debug)]
pub(crate) struct RevealState {
    pub(crate) title: String,
    pub(crate) body: SecretString,
    /// Mode restored when the overlay closes, so a note reveal returns to the
    /// notes workspace instead of dropping into credential details.
    pub(crate) return_to: Mode,
    /// First visible body line; the overlay scrolls for long values.
    pub(crate) scroll: u16,
    /// Body rows the renderer last displayed. Layout owns this value, so the
    /// renderer writes it back through interior mutability and key handling
    /// clamps scrolling to the same window the user actually sees.
    pub(crate) visible: Cell<u16>,
}

/// Pending add-custom-field data collected across staged dialogs.
#[derive(Debug)]
pub(crate) struct AddFieldDraft {
    pub(crate) key: String,
    pub(crate) label: String,
    pub(crate) field_type: CredentialFieldType,
    pub(crate) sensitive: bool,
}

impl Default for AddFieldDraft {
    fn default() -> Self {
        Self {
            key: String::new(),
            label: String::new(),
            field_type: CredentialFieldType::Text,
            sensitive: false,
        }
    }
}

/// Primary content view of the TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum View {
    /// Credential list and details.
    #[default]
    Credentials,
    /// Secure-note list and details.
    Notes,
    /// Reusable tag inventory inside the credentials workspace.
    Tags,
    /// Project and dynamic-environment workspace.
    Projects,
    /// Credentials dashboard: aggregated, secret-free credential activity.
    CredentialsDashboard,
    /// Projects dashboard: aggregated, secret-free execution activity.
    ProjectsDashboard,
    /// Security inspection and key-management workflows.
    Security,
    /// Usage and execution observability. This view is reachable from both
    /// top-level modes; `UsagePanel::return_view` remembers where to go back.
    Usage,
}

impl View {
    /// Whether this view belongs to the credentials workspace.
    #[must_use]
    pub(crate) const fn in_credentials_workspace(self) -> bool {
        matches!(
            self,
            Self::Credentials | Self::Notes | Self::Tags | Self::CredentialsDashboard
        )
    }

    /// Whether tag management is meaningful in this view.
    #[must_use]
    pub(crate) const fn is_tag_surface(self) -> bool {
        matches!(self, Self::Credentials | Self::Tags)
    }
}

/// Top-level workspace of the two-workspace navigation model. Shared
/// management pages (Usage, Security) do not define a third workspace; they
/// keep the workspace they were opened from highlighted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Workspace {
    /// Credentials, secure notes, folders, and tags.
    Credentials,
    /// Projects, environments, variables, and managed runs.
    Projects,
}

/// Which pane holds focus in the credentials view.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Pane {
    /// Folder tree sidebar.
    Tree,
    /// Credential or note list.
    #[default]
    List,
    /// Details pane.
    Details,
}

impl Pane {
    /// Next pane in tab order.
    #[must_use]
    pub(crate) const fn next(self) -> Self {
        match self {
            Self::Tree => Self::List,
            Self::List => Self::Details,
            Self::Details => Self::Tree,
        }
    }

    /// Previous pane in tab order (Shift-Tab).
    #[must_use]
    pub(crate) const fn previous(self) -> Self {
        match self {
            Self::Tree => Self::Details,
            Self::List => Self::Tree,
            Self::Details => Self::List,
        }
    }
}

/// Moves a bounded selection index to the first or last element. Empty
/// collections clamp to zero, so `g`/`G` never panic or point past the end.
pub(crate) fn move_to_edge(index: &mut usize, len: usize, last: bool) {
    *index = if last { len.saturating_sub(1) } else { 0 };
}

/// One visible flattened folder-tree row.
#[derive(Debug, Clone)]
pub(crate) struct TreeRow {
    pub(crate) id: String,
    pub(crate) parent_id: Option<String>,
    pub(crate) name: String,
    pub(crate) path: String,
    pub(crate) depth: usize,
    pub(crate) credential_count: usize,
    pub(crate) has_children: bool,
    pub(crate) expanded: bool,
    pub(crate) revision: u64,
}

/// Organization presentation state. Holds no business logic — only the
/// latest service projections and UI selection/filter positions.
#[derive(Debug, Default)]
pub(crate) struct OrgState {
    pub(crate) tree_rows: Vec<TreeRow>,
    pub(crate) expanded: std::collections::BTreeSet<String>,
    pub(crate) tree_selected: usize,
    pub(crate) pane: Pane,
    /// Active folder filter: folder id plus display label.
    pub(crate) folder_filter: Option<(String, String)>,
    pub(crate) unfiled_only: bool,
    pub(crate) tag_filter: Vec<String>,
    pub(crate) tag_match_all: bool,
    pub(crate) tags: Vec<TagDetails>,
    /// Selected row in the tags inventory.
    pub(crate) tag_selected: usize,
    pub(crate) notes: Vec<NoteMetadata>,
    pub(crate) view: View,
    pub(crate) note_selected: usize,
    /// Restrict the notes view to one owning credential.
    pub(crate) note_credential_filter: Option<(String, String)>,
    /// Marked credential ids for bulk operations.
    pub(crate) marks: std::collections::BTreeSet<String>,
    /// Scratch value for staged picker flows (tag id, strategy key).
    pub(crate) pending: String,
    /// Scratch secondary value (tag reference revision source id).
    pub(crate) pending_revision: u64,
}

impl OrgState {
    /// Rebuilds flattened visible rows from the authoritative tree.
    pub(crate) fn rebuild_rows(&mut self, tree: &[FolderTreeNode]) {
        fn walk(
            node: &FolderTreeNode,
            depth: usize,
            expanded: &std::collections::BTreeSet<String>,
            out: &mut Vec<TreeRow>,
        ) {
            let is_expanded = expanded.contains(node.folder.id.as_str());
            out.push(TreeRow {
                id: node.folder.id.clone(),
                parent_id: node.folder.parent_id.clone(),
                name: node.folder.name.clone(),
                path: node.folder.path.clone(),
                depth,
                credential_count: node.folder.credential_count,
                has_children: !node.children.is_empty(),
                expanded: is_expanded,
                revision: node.folder.revision,
            });
            if is_expanded {
                for child in &node.children {
                    walk(child, depth + 1, expanded, out);
                }
            }
        }
        let mut rows = Vec::new();
        for node in tree {
            walk(node, 0, &self.expanded, &mut rows);
        }
        // Preserve selection by folder id where possible.
        let selected_id = self
            .tree_rows
            .get(self.tree_selected)
            .map(|row| row.id.clone());
        self.tree_rows = rows;
        if let Some(id) = selected_id
            && let Some(index) = self.tree_rows.iter().position(|row| row.id == id)
        {
            self.tree_selected = index;
            return;
        }
        if self.tree_rows.is_empty() {
            self.tree_selected = 0;
        } else if self.tree_selected >= self.tree_rows.len() {
            self.tree_selected = self.tree_rows.len() - 1;
        }
    }

    /// Currently highlighted tree row.
    #[must_use]
    pub(crate) fn selected_row(&self) -> Option<&TreeRow> {
        self.tree_rows.get(self.tree_selected)
    }

    /// Currently highlighted note.
    #[must_use]
    pub(crate) fn selected_note(&self) -> Option<&NoteMetadata> {
        self.notes.get(self.note_selected)
    }

    /// Currently highlighted tag.
    #[must_use]
    pub(crate) fn selected_tag(&self) -> Option<&TagDetails> {
        self.tags.get(self.tag_selected)
    }

    /// Keeps the tag selection inside the refreshed tag inventory.
    pub(crate) fn clamp_tag_selection(&mut self) {
        if self.tags.is_empty() {
            self.tag_selected = 0;
        } else if self.tag_selected >= self.tags.len() {
            self.tag_selected = self.tags.len() - 1;
        }
    }
}

/// Purpose of a generic list-picker dialog. Every variant maps onto exactly
/// one shared-service operation at submit time in `app.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PickerPurpose {
    /// Destination folder for moving marked or selected credentials.
    MoveCredentialsToFolder,
    /// New parent for the selected tree folder.
    MoveFolderToParent,
    /// Folder removal strategy selection.
    FolderRemoveStrategy,
    /// Tag to assign to the selected credential.
    AssignTag,
    /// Tag to unassign from the selected credential.
    UnassignTag,
    /// Tag to add to the credential filter.
    AddTagFilter,
    /// Source tag for a merge operation.
    MergeTagSource,
    /// Target tag for a merge operation.
    MergeTagTarget,
    /// Folder assignment for the selected standalone note.
    NoteFolder,
    /// How to obtain `.env` import input: file path or pasted content.
    DotenvSource,
    /// Conflict strategy applied to a previewed `.env` import.
    DotenvStrategy,
    /// Right-hand environment for a comparison report.
    CompareEnvironment,
    /// Whether a variable value is entered directly or references a
    /// credential field.
    VariableSource,
    /// Credential referenced by a variable.
    CredentialReference,
    /// Field of the referenced credential.
    CredentialField,
    /// Whether a duplicated project keeps direct values.
    ProjectDuplicateValues,
    /// Toggles environments included in a managed run.
    RunEnvironment,
    /// Usage filter by project.
    UsageProjectFilter,
    /// Usage filter by environment.
    UsageEnvironmentFilter,
    /// Usage filter by execution status.
    UsageStatusFilter,
}

/// Generic row-picker dialog for folder/tag/strategy selection.
#[derive(Debug)]
pub(crate) struct ListPicker {
    pub(crate) title: String,
    /// `(value, label)` rows; the value is a folder id, tag name, or strategy key.
    pub(crate) rows: Vec<(String, String)>,
    pub(crate) index: usize,
    pub(crate) purpose: PickerPurpose,
    pub(crate) return_mode: Mode,
}

/// Generic multiline text dialog used for `.env` content and other
/// line-oriented input that must not pass through a single-line buffer. The
/// embedded editor zeroizes its document and undo fragments on drop.
pub(crate) struct MultilineDialog {
    pub(crate) title: String,
    pub(crate) editor: NoteTextEditor,
    /// Whether the document is masked while typing.
    pub(crate) masked: bool,
    pub(crate) action: TextAction,
    pub(crate) return_mode: Mode,
}

impl std::fmt::Debug for MultilineDialog {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MultilineDialog")
            .field("title", &self.title)
            .field("content", &"<redacted>")
            .field("masked", &self.masked)
            .field("action", &self.action)
            .finish_non_exhaustive()
    }
}

/// Outcome of one key event delivered to a multiline dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MultilineAction {
    /// Keep editing.
    Continue,
    /// Submit the document to the owning action.
    Submit,
    /// Close without submitting.
    Cancel,
}

/// Multiline note editor state. The embedded text editor zeroizes the buffer
/// and every undo fragment on drop because note content is arbitrary secret
/// material. `Debug` is implemented manually so no content or undo fragment
/// can ever appear in structural output.
pub(crate) struct NoteEditor {
    pub(crate) title: String,
    /// Grapheme-safe multiline editing engine (content, cursor, selection,
    /// viewport, undo/redo).
    pub(crate) editor: NoteTextEditor,
    format: NoteFormat,
    original_format: NoteFormat,
    /// Whether the editor creates a new note or updates an existing one.
    pub(crate) note_id: Option<String>,
    pub(crate) expected_revision: u64,
    /// Owning credential id when creating an attached note.
    pub(crate) credential_id: Option<String>,
    /// Title captured for a new note before the editor opens.
    pub(crate) note_title: String,
    pub(crate) return_mode: Mode,
    preview: bool,
    // Presentational preview scroll; interior mutability keeps frame
    // rendering read-only over `AppState` and carries no secret data.
    preview_scroll: std::cell::Cell<usize>,
    discard_armed: bool,
}

impl std::fmt::Debug for NoteEditor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoteEditor")
            .field("title", &self.title)
            .field("content", &"<redacted>")
            .field("format", &self.format)
            .field("note_id", &self.note_id)
            .field("expected_revision", &self.expected_revision)
            .field("preview", &self.preview)
            .field("discard_armed", &self.discard_armed)
            .finish_non_exhaustive()
    }
}

impl NoteEditor {
    /// Creates an editor for a new note. New notes start in Plain format;
    /// the operator can toggle the format before saving.
    #[must_use]
    pub(crate) fn for_create(
        title: String,
        note_title: String,
        credential_id: Option<String>,
        return_mode: Mode,
    ) -> Self {
        Self {
            title,
            editor: NoteTextEditor::new(String::new()),
            format: NoteFormat::Plain,
            original_format: NoteFormat::Plain,
            note_id: None,
            expected_revision: 0,
            credential_id,
            note_title,
            return_mode,
            preview: false,
            preview_scroll: std::cell::Cell::new(0),
            discard_armed: false,
        }
    }

    /// Creates an editor over existing, explicitly authorized note content.
    /// The format is parsed from the stored note metadata; the caller fails
    /// closed and does not open the editor when parsing fails.
    #[must_use]
    pub(crate) fn for_edit(
        title: String,
        note_title: String,
        note_id: String,
        expected_revision: u64,
        content: String,
        format: NoteFormat,
        return_mode: Mode,
    ) -> Self {
        Self {
            title,
            editor: NoteTextEditor::new(content),
            format,
            original_format: format,
            note_id: Some(note_id),
            expected_revision,
            credential_id: None,
            note_title,
            return_mode,
            preview: false,
            preview_scroll: std::cell::Cell::new(0),
            discard_armed: false,
        }
    }

    /// Current note format.
    #[must_use]
    pub(crate) fn format(&self) -> NoteFormat {
        self.format
    }

    /// Toggles between Plain and Markdown. A format change alone is already
    /// an unsaved change.
    pub(crate) fn toggle_format(&mut self) {
        self.format = match self.format {
            NoteFormat::Plain => NoteFormat::Markdown,
            NoteFormat::Markdown => NoteFormat::Plain,
        };
    }

    /// Whether the format differs from the format the note was opened with.
    #[must_use]
    pub(crate) fn format_changed(&self) -> bool {
        self.format != self.original_format
    }

    /// Whether anything (content or format) differs from the opened state.
    /// Conservative: undoing every content edit returns to a clean state;
    /// retyping identical content may still report dirty — the safe direction.
    #[must_use]
    pub(crate) fn has_unsaved_changes(&self) -> bool {
        self.editor.has_unsaved_changes() || self.format_changed()
    }

    /// Whether the Markdown preview is active.
    #[must_use]
    pub(crate) fn is_preview(&self) -> bool {
        self.preview
    }

    /// Toggles the Markdown preview. Entering preview resets its scroll.
    pub(crate) fn toggle_preview(&mut self) {
        self.preview = !self.preview;
        if self.preview {
            self.preview_scroll.set(0);
        }
    }

    /// Current preview scroll in visual rows.
    #[must_use]
    pub(crate) fn preview_scroll(&self) -> usize {
        self.preview_scroll.get()
    }

    /// Scrolls the preview by signed rows; negative scrolls up. The value is
    /// clamped at zero here and against the wrapped document length at render
    /// time.
    pub(crate) fn scroll_preview(&mut self, delta: isize) {
        let current = self.preview_scroll.get();
        let magnitude = delta.unsigned_abs();
        let next = if delta.is_negative() {
            current.saturating_sub(magnitude)
        } else {
            current.saturating_add(magnitude)
        };
        self.preview_scroll.set(next);
    }

    /// Clamps the preview scroll against the rendered row count. Called from
    /// the render path through interior mutability; carries no secret data.
    pub(crate) fn clamp_preview_scroll(&self, total_rows: usize, height: usize) {
        let max_scroll = total_rows.saturating_sub(height);
        if self.preview_scroll.get() > max_scroll {
            self.preview_scroll.set(max_scroll);
        }
    }

    /// Whether one Esc press already armed the dirty-buffer discard warning.
    #[must_use]
    pub(crate) fn discard_armed(&self) -> bool {
        self.discard_armed
    }

    /// Arms the discard confirmation (first Esc on a dirty editor).
    pub(crate) fn arm_discard(&mut self) {
        self.discard_armed = true;
    }

    /// Clears the discard confirmation when the operator continues working.
    pub(crate) fn clear_discard_armed(&mut self) {
        self.discard_armed = false;
    }
}

/// Key-management workflow currently collecting masked input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyFlowKind {
    /// `KeyService::verify` for the protected owner key file.
    VerifyKeyFile,
    /// `SecurityService::verify_integrity` for the full database check.
    VerifyIntegrity,
    /// `KeyService::change_passphrase`; rewraps protection, not key material.
    ChangePassphrase,
    /// `KeyService::copy_protected_key`.
    CopyProtectedKey,
    /// `KeyService::create_share_key`.
    CreateShareKey,
}

/// Current masked-input step of a key-management workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyFlowStep {
    /// Non-secret protected destination path.
    DestinationPath,
    /// Current owner/key-file passphrase.
    CurrentPassphrase,
    /// New, destination, or share passphrase.
    NewPassphrase,
    /// Confirmation of the new/destination/share passphrase.
    ConfirmPassphrase,
}

impl KeyFlowStep {
    /// Next text-input step for this flow kind, or `None` when input is complete.
    #[must_use]
    pub(crate) fn next(self, kind: KeyFlowKind) -> Option<Self> {
        match self {
            Self::DestinationPath => Some(Self::CurrentPassphrase),
            Self::CurrentPassphrase => match kind {
                KeyFlowKind::VerifyKeyFile | KeyFlowKind::VerifyIntegrity => None,
                KeyFlowKind::ChangePassphrase
                | KeyFlowKind::CopyProtectedKey
                | KeyFlowKind::CreateShareKey => Some(Self::NewPassphrase),
            },
            Self::NewPassphrase => Some(Self::ConfirmPassphrase),
            Self::ConfirmPassphrase => None,
        }
    }
}

/// Collected workflow secrets. Every field is zeroizing and `Debug` is
/// intentionally absent so collected passphrases cannot leak through
/// structural output.
#[derive(Default)]
pub(crate) struct KeyFlowSecrets {
    pub(crate) current: Option<Zeroizing<String>>,
    pub(crate) new_value: Option<Zeroizing<String>>,
    pub(crate) new_value_confirmation: Option<Zeroizing<String>>,
}

/// In-progress key workflow. The destination path is operational metadata;
/// passphrases remain masked and are never rendered.
#[derive(Default)]
pub(crate) struct KeyFlow {
    pub(crate) kind: Option<KeyFlowKind>,
    pub(crate) step: Option<KeyFlowStep>,
    pub(crate) destination: String,
    pub(crate) secrets: KeyFlowSecrets,
}

impl KeyFlow {
    /// Starts a workflow at its first input step.
    #[must_use]
    pub(crate) fn new(kind: KeyFlowKind, step: KeyFlowStep) -> Self {
        Self {
            kind: Some(kind),
            step: Some(step),
            destination: String::new(),
            secrets: KeyFlowSecrets::default(),
        }
    }
}

impl std::fmt::Debug for KeyFlow {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KeyFlow")
            .field("kind", &self.kind)
            .field("step", &self.step)
            .field("destination", &"<redacted>")
            .field("secrets", &"<redacted>")
            .finish()
    }
}

/// Security-view presentation state. Inspection and verification results are
/// service projections only; collected workflow secrets live in `KeyFlow`.
#[derive(Debug, Default)]
pub(crate) struct SecurityUiState {
    /// Latest read-only inspection, when the service could provide one.
    pub(crate) inspection: Option<SecurityInspection>,
    /// Last inspection/service error, already safe for the status surface.
    pub(crate) error: Option<String>,
    /// Last successful `KeyService::verify` result.
    pub(crate) key_verification: Option<KeyVerification>,
    /// Last successful `SecurityService::verify_integrity` result.
    pub(crate) integrity_verification: Option<SecurityVerification>,
    /// Last successful key mutation/copy/share receipt.
    pub(crate) operation_receipt: Option<KeyOperationReceipt>,
    /// Active masked-input workflow.
    pub(crate) flow: Option<KeyFlow>,
    /// Whether cryptographic parameters and identifier details are expanded.
    pub(crate) details_expanded: bool,
    /// Vertical scroll offset for the security overview.
    pub(crate) scroll: Cell<usize>,
    /// Maximum scroll offset computed by the last render pass.
    pub(crate) scroll_max: Cell<usize>,
    /// Content view to restore when leaving security.
    pub(crate) return_view: View,
}

impl SecurityUiState {
    /// Scrolls by a signed row delta, clamped to the rendered maximum.
    pub(crate) fn scroll_by(&self, delta: isize) {
        let current = self.scroll.get();
        let max = self.scroll_max.get();
        let next = if delta.is_negative() {
            current.saturating_sub(delta.unsigned_abs())
        } else {
            current.saturating_add(delta.unsigned_abs()).min(max)
        };
        self.scroll.set(next.min(max));
    }

    /// Moves to the first or last rendered row.
    pub(crate) fn scroll_to_edge(&self, bottom: bool) {
        self.scroll
            .set(if bottom { self.scroll_max.get() } else { 0 });
    }

    /// Clamps the persisted offset after a resize/render pass.
    pub(crate) fn clamp_scroll(&self, max: usize) {
        self.scroll_max.set(max);
        self.scroll.set(self.scroll.get().min(max));
    }
}

/// Root presentation state for the credential manager screen.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)] // Independent UI flags, not a state machine.
pub(crate) struct AppState {
    /// Current page of credential summaries.
    pub(crate) credentials: Vec<CredentialSummary>,
    /// Selected row in the credential list.
    pub(crate) selected: usize,
    /// Redacted details for the selected credential.
    pub(crate) details: Option<CredentialDetails>,
    /// Selected row in the fields table.
    pub(crate) field_index: usize,
    /// Live search query.
    pub(crate) query: String,
    /// When set, the search query changed at this instant and the list will
    /// be refreshed once the debounce interval elapses without another key.
    pub(crate) search_pending: Option<std::time::Instant>,
    /// Total credentials matching the current query.
    pub(crate) total: usize,
    /// Bounded page offset into the filtered credential list. Always a
    /// multiple of `PAGE_SIZE` and clamped against the authoritative total.
    pub(crate) offset: usize,
    /// Template id to display-name map for the list column.
    pub(crate) template_names: std::collections::BTreeMap<String, String>,
    /// Current interaction mode.
    pub(crate) mode: Mode,
    /// Active modal dialog, when `mode == ConfirmDialog`.
    pub(crate) dialog: Option<Dialog>,
    /// Active create flow, when `mode == Create`.
    pub(crate) create: Option<CreateFlow>,
    /// Revealed value overlay, when `mode == RevealView`.
    pub(crate) reveal: Option<RevealState>,
    /// Command-palette overlay, when `mode == Palette`.
    pub(crate) palette: Option<PaletteState>,
    /// In-progress custom-field draft.
    pub(crate) add_field: AddFieldDraft,
    /// Single-line status message (already sanitized).
    pub(crate) status: String,
    /// Whether the status line reports an error.
    pub(crate) status_is_error: bool,
    /// Vault identifier shown in the toolbar.
    pub(crate) vault_id: Option<String>,
    /// Session lock state shown in the toolbar.
    pub(crate) locked: bool,
    /// Whether a quit was requested.
    pub(crate) quit: bool,
    /// Whether a lock-and-quit was requested.
    pub(crate) lock_requested: bool,
    /// Folder/tag/note organization presentation state.
    pub(crate) org: OrgState,
    /// Security inspection, verification results, and key-flow state.
    pub(crate) security: SecurityUiState,
    /// Projects workspace navigation and run-builder state. Kept separate
    /// from credential state so mode switching never loses either side's
    /// selection or filters.
    pub(crate) projects: super::projects::Workspace,
    /// Usage/observability view state, shared by both top-level modes.
    pub(crate) usage: super::usage::Panel,
    /// Aggregated dashboard documents and their scroll position.
    pub(crate) dashboard: super::dashboard::Dashboard,
    /// Active workspace transition, when animation is enabled.
    pub(crate) transition: Option<Transition>,
    /// First visible help-overlay row.
    pub(crate) help_scroll: Cell<usize>,
    /// Maximum useful help offset, updated by the renderer for the current
    /// terminal size and contextual group.
    pub(crate) help_scroll_max: Cell<usize>,
    /// Whether workspace transitions may animate in this session.
    pub(crate) transitions: bool,
}

impl AppState {
    /// Creates the initial state for an unlocked session.
    #[must_use]
    pub(crate) fn new(vault_id: Option<String>) -> Self {
        Self {
            credentials: Vec::new(),
            selected: 0,
            details: None,
            field_index: 0,
            query: String::new(),
            search_pending: None,
            total: 0,
            offset: 0,
            template_names: std::collections::BTreeMap::new(),
            mode: Mode::Normal,
            dialog: None,
            create: None,
            reveal: None,
            palette: None,
            add_field: AddFieldDraft::default(),
            status: String::new(),
            status_is_error: false,
            vault_id,
            locked: false,
            quit: false,
            lock_requested: false,
            org: OrgState::default(),
            security: SecurityUiState::default(),
            projects: super::projects::Workspace::default(),
            usage: super::usage::Panel::default(),
            dashboard: super::dashboard::Dashboard::default(),
            transition: None,
            help_scroll: Cell::new(0),
            help_scroll_max: Cell::new(0),
            transitions: false,
        }
    }

    /// Starts the bounded workspace transition when animation is enabled.
    /// Reduced-motion sessions keep `None`, so no frame is ever driven.
    pub(crate) fn begin_transition(&mut self) {
        self.transition = self.transitions.then(Transition::start);
    }

    /// Moves the credential selection down, clamped to the list.
    pub(crate) fn select_next(&mut self) {
        if self.selected + 1 < self.credentials.len() {
            self.selected += 1;
            self.details = None;
        }
    }

    /// Moves the credential selection up.
    pub(crate) fn select_prev(&mut self) {
        self.selected = self.selected.saturating_sub(1);
        self.details = None;
    }

    /// Keeps the selection inside the list after a refresh.
    pub(crate) fn clamp_selection(&mut self) {
        if self.credentials.is_empty() {
            self.selected = 0;
        } else if self.selected >= self.credentials.len() {
            self.selected = self.credentials.len() - 1;
        }
    }

    /// Moves the field selection down, clamped to the details field count.
    pub(crate) fn field_next(&mut self) {
        let count = self.details.as_ref().map_or(0, |d| d.fields.len());
        if self.field_index + 1 < count {
            self.field_index += 1;
        }
    }

    /// Moves the field selection up.
    pub(crate) fn field_prev(&mut self) {
        self.field_index = self.field_index.saturating_sub(1);
    }

    /// Keeps the field index inside the details field list.
    pub(crate) fn clamp_field_index(&mut self) {
        let count = self.details.as_ref().map_or(0, |d| d.fields.len());
        if count == 0 || self.field_index >= count {
            self.field_index = count.saturating_sub(1);
        }
    }

    /// Returns the selected credential summary.
    #[must_use]
    pub(crate) fn selected_summary(&self) -> Option<&CredentialSummary> {
        self.credentials.get(self.selected)
    }

    /// Returns the selected field within the loaded details, when any.
    #[must_use]
    pub(crate) fn selected_field(&self) -> Option<&CredentialField> {
        self.details
            .as_ref()
            .and_then(|details| details.fields.get(self.field_index))
    }

    /// View the shared Usage/Security pages return to, or the current view.
    #[must_use]
    pub(crate) fn home_view(&self) -> View {
        match self.org.view {
            View::Usage => self.usage.return_view,
            View::Security => self.security.return_view,
            view => view,
        }
    }

    /// Whether any credentials-workspace filter is restricting the list.
    #[must_use]
    pub(crate) fn has_org_filters(&self) -> bool {
        self.org.folder_filter.is_some() || self.org.unfiled_only || !self.org.tag_filter.is_empty()
    }

    /// Whether activating All Credentials changes anything: a different view,
    /// a different pane, or an active organization filter.
    #[must_use]
    pub(crate) fn needs_credentials_reset(&self) -> bool {
        self.org.view != View::Credentials || self.org.pane != Pane::List || self.has_org_filters()
    }

    /// Active top-level workspace for the mode switcher and contextual nav.
    #[must_use]
    pub(crate) fn workspace(&self) -> Workspace {
        if self.home_view().in_credentials_workspace() {
            Workspace::Credentials
        } else {
            Workspace::Projects
        }
    }

    /// Mode the operator effectively sits in for action availability. While
    /// the palette overlay is open this is the mode it was opened from, since
    /// the overlay itself is modal and transient.
    #[must_use]
    pub(crate) fn effective_mode(&self) -> Mode {
        if self.mode == Mode::Palette
            && let Some(palette) = &self.palette
        {
            return palette.return_mode;
        }
        self.mode
    }

    /// Display name for a template id, falling back to the raw id.
    #[must_use]
    pub(crate) fn template_display<'a>(&'a self, template_id: &'a str) -> &'a str {
        self.template_names
            .get(template_id.strip_prefix("template.").unwrap_or(template_id))
            .or_else(|| self.template_names.get(template_id))
            .map_or(template_id, String::as_str)
    }

    /// Sets a sanitized status line.
    pub(crate) fn set_status(&mut self, message: impl Into<String>, is_error: bool) {
        self.status = crate::presentation::terminal::sanitize_control_text(&message.into())
            .replace(['\n', '\r'], " ");
        self.status_is_error = is_error;
    }

    /// Clears the revealed overlay and drops its plaintext buffer.
    pub(crate) fn clear_reveal(&mut self) {
        if let Some(reveal) = self.reveal.take() {
            self.mode = reveal.return_to;
        }
    }

    /// Drops transient overlays after a terminal resize. Overlays are
    /// anchored to stale coordinates and may carry revealed plaintext or
    /// typed secret buffers, so they never survive a resize. A note editor
    /// with unsaved content is the one exception: silently discarding the
    /// operator's edit would be worse than re-centering it on the next frame.
    pub(crate) fn handle_resize(&mut self) {
        // A transition is anchored to the old geometry; drop it rather than
        // masking a mismatched region.
        self.transition = None;
        let dirty_note_editor = matches!(
            &self.dialog,
            Some(Dialog::NoteEditor(editor)) if editor.has_unsaved_changes()
        );
        self.reveal = None;
        self.palette = None;
        self.create = None;
        if !dirty_note_editor {
            self.dialog = None;
        }
        if !dirty_note_editor && self.mode != Mode::Normal {
            self.mode = Mode::Normal;
        }
        // Staged import/variable buffers may hold plaintext secrets.
        self.projects.clear_pending();
    }
}

/// Human-safe description of a field's redacted value state.
#[must_use]
pub(crate) fn value_state_text(state: &FieldValueState) -> String {
    match state {
        FieldValueState::Missing => "missing".to_owned(),
        FieldValueState::Empty => "empty".to_owned(),
        FieldValueState::Present {
            redacted,
            element_count,
        } => {
            if *element_count > 1 {
                format!("present ({element_count} values, masked)")
            } else if *redacted {
                "present (masked)".to_owned()
            } else {
                "present".to_owned()
            }
        }
        FieldValueState::Inapplicable => "n/a".to_owned(),
        FieldValueState::Unreadable => "unreadable".to_owned(),
    }
}

/// Renders an edit buffer, masking sensitive input.
#[must_use]
pub(crate) fn display_buffer(buffer: &str, masked: bool) -> String {
    if masked {
        "*".repeat(buffer.chars().count())
    } else {
        buffer.to_owned()
    }
}

/// Appends a character to a bounded input buffer.
pub(crate) fn push_bounded(buffer: &mut String, ch: char, bound: usize) {
    if ch.is_control() || buffer.len() >= bound {
        return;
    }
    buffer.push(ch);
}

#[cfg(test)]
mod tests {
    use super::{
        AppState, CreateForm, FieldValueState, Mode, PAGE_SIZE, PaletteState, Pane, RevealState,
        TuiAction, View, Workspace, action_available, clamp_offset, display_buffer, filter_palette,
        move_to_edge, next_page_offset, palette_entries, prev_page_offset, push_bounded,
        relabel_supported, value_state_text,
    };
    use crate::modules::credential::domain::{
        CopyPolicy, CredentialField, CredentialFieldType, CredentialId, CredentialSummary,
        ExportPolicy, FieldKey, FieldOrigin, ReauthenticationPolicy, RevealPolicy, TemplateId,
        ValidationConstraints, VaultId,
    };
    use crate::security::secrets::SecretString;

    fn summary(name: &str) -> CredentialSummary {
        CredentialSummary {
            id: CredentialId::new(format!("id_{name}")).unwrap(),
            vault_id: VaultId::new("vault_1").unwrap(),
            name: name.to_owned(),
            description: None,
            template_id: TemplateId::new("login").unwrap(),
            tags: vec![],
            folder_id: None,
            tag_ids: vec![],
            created_at: "2024-01-01T00:00:00Z".to_owned(),
            updated_at: "2024-01-01T00:00:00Z".to_owned(),
            revision: 0,
            deleted_at: None,
            expires_at: None,
        }
    }

    fn field(key: &str, origin: FieldOrigin) -> CredentialField {
        CredentialField {
            id: format!("field_{key}"),
            key: FieldKey::new(key).unwrap(),
            label: key.to_owned(),
            description: None,
            field_type: CredentialFieldType::Text,
            origin,
            required: false,
            sensitive: false,
            repeatable: false,
            copyable: true,
            searchable_locally: false,
            show_in_preview: false,
            copy_policy: CopyPolicy::Allowed,
            reveal_policy: RevealPolicy::Confirm,
            reauthentication_policy: ReauthenticationPolicy::Never,
            export_policy: ExportPolicy::EncryptedOnly,
            sort_order: 0,
            validation: ValidationConstraints::default(),
            value_state: FieldValueState::Missing,
        }
    }

    #[test]
    fn selection_clamps_at_bounds() {
        let mut state = AppState::new(None);
        state.credentials = vec![summary("a"), summary("b")];
        state.select_next();
        assert_eq!(state.selected, 1);
        state.select_next();
        assert_eq!(state.selected, 1);
        state.select_prev();
        assert_eq!(state.selected, 0);
        state.select_prev();
        assert_eq!(state.selected, 0);
    }

    #[test]
    fn refresh_shrinks_selection_into_range() {
        let mut state = AppState::new(None);
        state.credentials = vec![summary("a"), summary("b"), summary("c")];
        state.selected = 2;
        state.credentials.truncate(1);
        state.clamp_selection();
        assert_eq!(state.selected, 0);
        state.credentials.clear();
        state.clamp_selection();
        assert_eq!(state.selected, 0);
    }

    #[test]
    fn masked_buffer_never_shows_value() {
        assert_eq!(display_buffer("secret-value", true), "************");
        assert_eq!(display_buffer("plain", false), "plain");
    }

    #[test]
    fn input_buffers_enforce_bounds_and_reject_controls() {
        let mut buffer = String::new();
        push_bounded(&mut buffer, 'a', 4);
        push_bounded(&mut buffer, '\n', 4);
        push_bounded(&mut buffer, '\u{1b}', 4);
        assert_eq!(buffer, "a");
        for _ in 0..10 {
            push_bounded(&mut buffer, 'x', 4);
        }
        assert_eq!(buffer, "axxx");
    }

    #[test]
    fn value_states_render_without_plaintext() {
        assert_eq!(value_state_text(&FieldValueState::Missing), "missing");
        assert_eq!(value_state_text(&FieldValueState::Empty), "empty");
        assert_eq!(
            value_state_text(&FieldValueState::Present {
                redacted: true,
                element_count: 1
            }),
            "present (masked)"
        );
        assert_eq!(
            value_state_text(&FieldValueState::Present {
                redacted: false,
                element_count: 3
            }),
            "present (3 values, masked)"
        );
    }

    #[test]
    fn reveal_overlay_clears_back_to_details() {
        let mut state = AppState::new(None);
        state.mode = Mode::RevealView;
        state.reveal = Some(super::RevealState {
            title: "field".to_owned(),
            body: crate::security::secrets::SecretString::new("synthetic"),
            return_to: Mode::Details,
            scroll: 0,
            visible: std::cell::Cell::new(10),
        });
        state.clear_reveal();
        assert!(state.reveal.is_none());
        assert_eq!(state.mode, Mode::Details);
    }

    #[test]
    fn reveal_restores_the_mode_it_opened_from() {
        let mut state = AppState::new(None);
        state.mode = Mode::RevealView;
        state.reveal = Some(RevealState {
            title: "Note: standup".to_owned(),
            body: crate::security::secrets::SecretString::new("synthetic"),
            return_to: Mode::Normal,
            scroll: 0,
            visible: std::cell::Cell::new(10),
        });
        state.clear_reveal();
        assert!(state.reveal.is_none());
        assert_eq!(state.mode, Mode::Normal);
    }

    #[test]
    fn text_dialog_edits_at_the_cursor() {
        let mut dialog = super::TextDialog {
            title: "name".to_owned(),
            buffer: zeroize::Zeroizing::new("abcd".to_owned()),
            masked: false,
            bound: 16,
            action: super::TextAction::DuplicateName,
            return_mode: Mode::Normal,
            cursor: 4,
        };
        dialog.move_cursor(false);
        dialog.move_cursor(false);
        dialog.insert_char('X');
        assert_eq!(&*dialog.buffer, "abXcd");
        assert_eq!(dialog.cursor, 3);
        dialog.backspace();
        assert_eq!(&*dialog.buffer, "abcd");
        dialog.delete();
        assert_eq!(&*dialog.buffer, "abd");
        dialog.cursor_edge(false);
        dialog.insert_char('Z');
        assert_eq!(&*dialog.buffer, "Zabd");
    }

    #[test]
    fn text_dialog_backspace_removes_a_whole_grapheme() {
        let mut dialog = super::TextDialog {
            title: "name".to_owned(),
            buffer: zeroize::Zeroizing::new("a\u{301}b".to_owned()),
            masked: false,
            bound: 16,
            action: super::TextAction::DuplicateName,
            return_mode: Mode::Normal,
            cursor: 3,
        };
        dialog.backspace();
        assert_eq!(&*dialog.buffer, "b");
        assert_eq!(dialog.cursor, 0);
    }

    #[test]
    fn status_line_is_sanitized_and_flattened() {
        let mut state = AppState::new(None);
        state.set_status("bad\u{1b}]8;;x\u{7}\nline", true);
        assert!(!state.status.contains('\u{1b}'));
        assert!(!state.status.contains('\n'));
        assert!(state.status_is_error);
    }

    #[test]
    fn create_form_starts_on_name_row() {
        let form = CreateForm {
            template: crate::modules::credential::service::CredentialTemplateDetail {
                id: "login".to_owned(),
                display_name: "Login".to_owned(),
                description: String::new(),
                category: "test".to_owned(),
                schema_version: 1,
                custom_fields_allowed: true,
                fields: vec![],
            },
            name: String::new(),
            entries: vec![],
            focus: CreateForm::NAME_ROW,
        };
        assert_eq!(form.focus, CreateForm::NAME_ROW);
    }

    fn details_with_fields(
        origins: &[FieldOrigin],
    ) -> crate::modules::credential::domain::CredentialDetails {
        crate::modules::credential::domain::CredentialDetails {
            id: CredentialId::new("id_alpha").unwrap(),
            vault_id: VaultId::new("vault_1").unwrap(),
            name: "alpha".to_owned(),
            description: None,
            template_id: TemplateId::new("login").unwrap(),
            template_version: 1,
            fields: origins
                .iter()
                .enumerate()
                .map(|(index, origin)| field(&format!("key{index}"), *origin))
                .collect(),
            tags: vec![],
            folder_id: None,
            tag_ids: vec![],
            created_at: "2024-01-01T00:00:00Z".to_owned(),
            updated_at: "2024-01-01T00:00:00Z".to_owned(),
            expires_at: None,
            rotation_interval_days: None,
            last_rotated_at: None,
            last_verified_at: None,
            revision: 2,
            deleted_at: None,
            favorite: false,
            production_sensitive: false,
        }
    }

    #[test]
    fn clamp_offset_stays_in_range() {
        assert_eq!(clamp_offset(0, 0, PAGE_SIZE), 0);
        assert_eq!(clamp_offset(100, 0, PAGE_SIZE), 0);
        assert_eq!(clamp_offset(0, 50, PAGE_SIZE), 0);
        assert_eq!(clamp_offset(0, 250, PAGE_SIZE), 0);
        assert_eq!(clamp_offset(100, 250, PAGE_SIZE), 100);
        assert_eq!(clamp_offset(200, 250, PAGE_SIZE), 200);
        // Out-of-range offsets clamp back to the last page start.
        assert_eq!(clamp_offset(300, 250, PAGE_SIZE), 200);
        assert_eq!(clamp_offset(100, 100, PAGE_SIZE), 0);
        assert_eq!(clamp_offset(400, 101, PAGE_SIZE), 100);
        assert_eq!(clamp_offset(0, 1, PAGE_SIZE), 0);
        // A zero limit is degenerate input, never a page.
        assert_eq!(clamp_offset(50, 100, 0), 0);
    }

    #[test]
    fn page_stepping_is_bounded_by_total() {
        assert_eq!(next_page_offset(0, 250, PAGE_SIZE), Some(100));
        assert_eq!(next_page_offset(100, 250, PAGE_SIZE), Some(200));
        assert_eq!(next_page_offset(200, 250, PAGE_SIZE), None);
        assert_eq!(next_page_offset(0, 100, PAGE_SIZE), None);
        assert_eq!(next_page_offset(0, 101, PAGE_SIZE), Some(100));
        assert_eq!(next_page_offset(0, 0, PAGE_SIZE), None);
        assert_eq!(
            next_page_offset(usize::MAX - 1, usize::MAX, PAGE_SIZE),
            None
        );
        assert_eq!(prev_page_offset(0, PAGE_SIZE), None);
        assert_eq!(prev_page_offset(100, PAGE_SIZE), Some(0));
        assert_eq!(prev_page_offset(200, PAGE_SIZE), Some(100));
    }

    #[test]
    fn relabel_eligibility_is_custom_only() {
        assert!(relabel_supported(&field("org_id", FieldOrigin::Custom)));
        assert!(!relabel_supported(&field(
            "password",
            FieldOrigin::Template
        )));
    }

    #[test]
    fn palette_availability_follows_context() {
        let mut state = AppState::new(None);
        // Empty vault: only context-free actions are offered.
        assert!(action_available(&state, TuiAction::CreateCredential));
        assert!(action_available(&state, TuiAction::StartSearch));
        assert!(action_available(&state, TuiAction::RefreshList));
        assert!(action_available(&state, TuiAction::LockAndExit));
        assert!(action_available(&state, TuiAction::Quit));
        assert!(action_available(&state, TuiAction::ShowHelp));
        assert!(!action_available(&state, TuiAction::RenameCredential));
        assert!(!action_available(&state, TuiAction::RelabelField));
        assert!(!action_available(&state, TuiAction::NextPage));
        assert!(!action_available(&state, TuiAction::PrevPage));

        // A selected credential enables metadata actions in the list focus.
        state.credentials = vec![summary("alpha")];
        state.total = 1;
        assert!(action_available(&state, TuiAction::RenameCredential));
        assert!(action_available(&state, TuiAction::EditDescription));
        assert!(action_available(&state, TuiAction::DuplicateCredential));
        assert!(action_available(&state, TuiAction::RemoveCredential));
        // Field actions require the details focus, not just a selected row.
        assert!(!action_available(&state, TuiAction::RelabelField));

        // Details focus with loaded fields enables the field actions.
        state.mode = Mode::Details;
        state.details = Some(details_with_fields(&[
            FieldOrigin::Template,
            FieldOrigin::Custom,
        ]));
        assert!(action_available(&state, TuiAction::RelabelField));
        assert!(action_available(&state, TuiAction::EditFieldValue));
        assert!(action_available(&state, TuiAction::ClearFieldValue));
        assert!(action_available(&state, TuiAction::RevealField));
        assert!(action_available(&state, TuiAction::CopyField));
        assert!(action_available(&state, TuiAction::AddCustomField));

        // Pagination availability follows the bounded offset and total.
        state.total = 250;
        assert!(action_available(&state, TuiAction::NextPage));
        assert!(!action_available(&state, TuiAction::PrevPage));
        state.offset = 100;
        assert!(action_available(&state, TuiAction::NextPage));
        assert!(action_available(&state, TuiAction::PrevPage));
        state.offset = 200;
        assert!(!action_available(&state, TuiAction::NextPage));
        assert!(action_available(&state, TuiAction::PrevPage));
    }

    #[test]
    fn palette_open_from_details_keeps_field_actions_available() {
        let mut state = AppState::new(None);
        state.credentials = vec![summary("alpha")];
        state.total = 1;
        state.mode = Mode::Details;
        state.details = Some(details_with_fields(&[FieldOrigin::Custom]));
        // Opening the palette must not hide the details-context actions.
        state.palette = Some(PaletteState {
            query: String::new(),
            index: 0,
            return_mode: Mode::Details,
        });
        state.mode = Mode::Palette;
        assert_eq!(state.effective_mode(), Mode::Details);
        assert!(action_available(&state, TuiAction::RelabelField));
        assert!(action_available(&state, TuiAction::RevealField));
    }

    #[test]
    fn palette_entries_cover_the_advertised_actions() {
        let mut state = AppState::new(None);
        state.credentials = vec![summary("alpha")];
        state.total = 250;
        state.offset = 100;
        state.mode = Mode::Details;
        state.details = Some(details_with_fields(&[FieldOrigin::Custom]));
        let offered: Vec<TuiAction> = palette_entries(&state)
            .iter()
            .map(|entry| entry.action)
            .collect();
        for required in [
            TuiAction::CreateCredential,
            TuiAction::StartSearch,
            TuiAction::RefreshList,
            TuiAction::RenameCredential,
            TuiAction::EditDescription,
            TuiAction::DuplicateCredential,
            TuiAction::RemoveCredential,
            TuiAction::AddCustomField,
            TuiAction::RelabelField,
            TuiAction::EditFieldValue,
            TuiAction::ClearFieldValue,
            TuiAction::RevealField,
            TuiAction::CopyField,
            TuiAction::PrevPage,
            TuiAction::NextPage,
            TuiAction::LockAndExit,
            TuiAction::Quit,
            TuiAction::ShowHelp,
        ] {
            assert!(
                offered.contains(&required),
                "palette must offer {required:?} when its context is active"
            );
        }
        // Every offered row carries visible text; no row is a bare action id.
        for entry in palette_entries(&state) {
            assert_ne!(entry.title, "");
            assert_ne!(entry.key_hint, "");
        }
    }

    #[test]
    fn palette_filter_matches_case_insensitively() {
        // A selected credential makes the metadata actions available so the
        // filter operates over the full context-dependent row set.
        let mut state = AppState::new(None);
        state.credentials = vec![summary("alpha")];
        state.total = 1;
        let entries = palette_entries(&state);
        assert_eq!(filter_palette(&entries, "").len(), entries.len());
        let renamed = filter_palette(&entries, "RENAME");
        assert!(
            renamed
                .iter()
                .any(|entry| entry.action == TuiAction::RenameCredential),
            "case-insensitive title match must find the rename row"
        );
        // Keywords catch synonyms that never appear in the visible title.
        let deleted = filter_palette(&entries, "delete");
        assert!(
            deleted
                .iter()
                .any(|entry| entry.action == TuiAction::RemoveCredential)
        );
        assert!(filter_palette(&entries, "zzzz-no-such-action").is_empty());
    }

    #[test]
    fn security_actions_are_context_gated() {
        let mut state = AppState::new(None);
        assert!(action_available(&state, TuiAction::OpenSecurityView));
        assert!(!action_available(&state, TuiAction::RefreshSecurity));
        assert!(!action_available(&state, TuiAction::VerifyIntegrity));
        assert!(!action_available(&state, TuiAction::ChangeKeyPassphrase));

        state.org.view = super::View::Security;
        assert!(!action_available(&state, TuiAction::OpenSecurityView));
        for action in [
            TuiAction::CloseSecurityView,
            TuiAction::RefreshSecurity,
            TuiAction::VerifyIntegrity,
            TuiAction::VerifyKeyFile,
            TuiAction::ChangeKeyPassphrase,
            TuiAction::CopyProtectedKey,
            TuiAction::CreateShareKey,
        ] {
            assert!(action_available(&state, action), "{action:?}");
        }
        assert!(!action_available(&state, TuiAction::CreateCredential));
        assert!(!action_available(&state, TuiAction::StartSearch));
        assert!(!action_available(&state, TuiAction::RefreshList));
    }

    #[test]
    fn key_flow_steps_follow_each_workflow_shape() {
        use super::{KeyFlowKind, KeyFlowStep};
        assert_eq!(
            KeyFlowStep::CurrentPassphrase.next(KeyFlowKind::VerifyKeyFile),
            None
        );
        assert_eq!(
            KeyFlowStep::CurrentPassphrase.next(KeyFlowKind::VerifyIntegrity),
            None
        );
        assert_eq!(
            KeyFlowStep::CurrentPassphrase.next(KeyFlowKind::ChangePassphrase),
            Some(KeyFlowStep::NewPassphrase)
        );
        assert_eq!(
            KeyFlowStep::DestinationPath.next(KeyFlowKind::CopyProtectedKey),
            Some(KeyFlowStep::CurrentPassphrase)
        );
        assert_eq!(
            KeyFlowStep::ConfirmPassphrase.next(KeyFlowKind::CreateShareKey),
            None
        );
    }

    #[test]
    fn key_flow_debug_never_contains_destination_or_secrets() {
        use super::{KeyFlow, KeyFlowKind, KeyFlowStep};
        let mut flow = KeyFlow::new(KeyFlowKind::CopyProtectedKey, KeyFlowStep::DestinationPath);
        flow.destination = "/tmp/key-destination-canary".to_owned();
        flow.secrets.current = Some(zeroize::Zeroizing::new("current-canary".to_owned()));
        flow.secrets.new_value = Some(zeroize::Zeroizing::new("new-canary".to_owned()));
        let rendered = format!("{flow:?}");
        assert!(!rendered.contains("key-destination-canary"));
        assert!(!rendered.contains("current-canary"));
        assert!(!rendered.contains("new-canary"));
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn pane_tab_order_round_trips() {
        assert_eq!(Pane::Tree.next(), Pane::List);
        assert_eq!(Pane::List.next(), Pane::Details);
        assert_eq!(Pane::Details.next(), Pane::Tree);
        for pane in [Pane::Tree, Pane::List, Pane::Details] {
            assert_eq!(pane.next().previous(), pane);
            assert_eq!(pane.previous().next(), pane);
        }
    }

    #[test]
    fn workspace_model_groups_views_under_two_modes() {
        let mut state = AppState::new(None);
        assert_eq!(state.workspace(), Workspace::Credentials);
        for view in [View::Credentials, View::Notes, View::Tags, View::Security] {
            state.org.view = view;
            assert_eq!(
                state.workspace(),
                Workspace::Credentials,
                "{view:?} belongs to the credentials workspace"
            );
        }
        state.org.view = View::Projects;
        assert_eq!(state.workspace(), Workspace::Projects);
        // Shared pages keep the workspace they were opened from highlighted.
        state.usage.return_view = View::Projects;
        state.org.view = View::Usage;
        assert_eq!(state.home_view(), View::Projects);
        assert_eq!(state.workspace(), Workspace::Projects);
        state.security.return_view = View::Tags;
        state.org.view = View::Security;
        assert_eq!(state.home_view(), View::Tags);
        assert_eq!(state.workspace(), Workspace::Credentials);
    }

    #[test]
    fn tag_selection_clamps_after_refresh() {
        let mut state = AppState::new(None);
        state.org.tag_selected = 7;
        state.org.clamp_tag_selection();
        assert_eq!(state.org.tag_selected, 0, "empty inventory clamps to zero");
        assert!(state.org.selected_tag().is_none());
    }

    #[test]
    fn move_to_edge_clamps_to_the_collection() {
        let mut index = 5;
        move_to_edge(&mut index, 3, false);
        assert_eq!(index, 0);
        move_to_edge(&mut index, 3, true);
        assert_eq!(index, 2);
        move_to_edge(&mut index, 0, true);
        assert_eq!(index, 0, "an empty collection clamps to zero");
    }

    #[test]
    fn resize_clears_overlays_and_revealed_plaintext() {
        let mut state = AppState::new(None);
        state.mode = Mode::RevealView;
        state.reveal = Some(RevealState {
            title: "password".to_owned(),
            body: SecretString::new("resize-canary".to_owned()),
            return_to: Mode::Details,
            scroll: 0,
            visible: std::cell::Cell::new(10),
        });
        state.palette = Some(PaletteState {
            query: "queued".to_owned(),
            index: 1,
            return_mode: Mode::Normal,
        });
        state.handle_resize();
        assert!(
            state.reveal.is_none(),
            "resize must drop revealed plaintext"
        );
        assert!(state.palette.is_none(), "resize must clear stale overlays");
        assert_eq!(state.mode, Mode::Normal);
    }

    #[test]
    fn resize_preserves_a_dirty_note_editor() {
        let mut state = AppState::new(None);
        let mut editor = super::NoteEditor::for_create(
            "New note".to_owned(),
            "title".to_owned(),
            None,
            Mode::Normal,
        );
        editor.editor.insert_paste("unsaved secret draft");
        assert!(editor.has_unsaved_changes());
        state.mode = Mode::ConfirmDialog;
        state.dialog = Some(super::Dialog::NoteEditor(Box::new(editor)));
        state.handle_resize();
        assert!(
            matches!(state.dialog, Some(super::Dialog::NoteEditor(_))),
            "a dirty editor is never discarded silently"
        );
        assert_eq!(state.mode, Mode::ConfirmDialog);
    }
}
