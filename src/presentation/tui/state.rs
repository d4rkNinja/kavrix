//! Presentation-only TUI state. No business rules live here; every mutation
//! is dispatched through the shared `CredentialService` in `app.rs`.

use zeroize::Zeroizing;

use crate::modules::credential::domain::{
    CredentialDetails, CredentialField, CredentialFieldType, CredentialSummary, FieldOrigin,
    FieldValueState,
};
use crate::modules::credential::service::{CredentialTemplateDetail, CredentialTemplateMetadata};
use crate::security::secrets::SecretString;

/// Hard input bound matching the credential-domain name limit.
pub(crate) const MAX_NAME_CHARS: usize = 256;
/// Hard input bound matching the credential-domain field-value byte limit.
pub(crate) const MAX_VALUE_CHARS: usize = 65_536;
/// Convenience input bound matching the shared service description byte limit.
pub(crate) const MAX_DESCRIPTION_CHARS: usize = 512;
/// Hard input bound for the command-palette filter line.
pub(crate) const MAX_PALETTE_QUERY_CHARS: usize = 128;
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
#[must_use]
pub(crate) fn action_available(state: &AppState, action: TuiAction) -> bool {
    let details_focused = state.effective_mode() == Mode::Details;
    match action {
        TuiAction::Quit
        | TuiAction::LockAndExit
        | TuiAction::ShowHelp
        | TuiAction::StartSearch
        | TuiAction::RefreshList
        | TuiAction::CreateCredential => true,
        TuiAction::NextPage => next_page_offset(state.offset, state.total, PAGE_SIZE).is_some(),
        TuiAction::PrevPage => prev_page_offset(state.offset, PAGE_SIZE).is_some(),
        TuiAction::RenameCredential
        | TuiAction::EditDescription
        | TuiAction::DuplicateCredential
        | TuiAction::RemoveCredential => state.selected_summary().is_some(),
        TuiAction::AddCustomField => details_focused && state.details.is_some(),
        TuiAction::EditFieldValue
        | TuiAction::ClearFieldValue
        | TuiAction::RelabelField
        | TuiAction::RevealField
        | TuiAction::CopyField => details_focused && state.selected_field().is_some(),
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
        }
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
        self.reveal = None;
        self.mode = Mode::Details;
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
        AppState, CreateForm, FieldValueState, Mode, PAGE_SIZE, PaletteState, TuiAction,
        action_available, clamp_offset, display_buffer, filter_palette, next_page_offset,
        palette_entries, prev_page_offset, push_bounded, relabel_supported, value_state_text,
    };
    use crate::modules::credential::domain::{
        CopyPolicy, CredentialField, CredentialFieldType, CredentialId, CredentialSummary,
        ExportPolicy, FieldKey, FieldOrigin, ReauthenticationPolicy, RevealPolicy, TemplateId,
        ValidationConstraints, VaultId,
    };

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
        });
        state.clear_reveal();
        assert!(state.reveal.is_none());
        assert_eq!(state.mode, Mode::Details);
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
}
