//! TUI application loop. Centralizes input handling and dispatches every
//! mutation through the shared `CredentialService`; no business rules here.

use std::io::Stdout;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use zeroize::Zeroizing;

use crate::modules::activity::UsageService;
use crate::modules::credential::domain::{
    CredentialError, CredentialFieldType, CredentialSort, EnvironmentMapEntryInput,
    EnvironmentMapValueInput, FieldValueInput, MaskedUpdate, SortDirection, TagMatch,
    ValidationConstraints,
};
use crate::modules::credential::folders::{
    CreateFolderRequest, FolderRemoveStrategy, FolderService, MoveCredentialsRequest,
    RemoveFolderRequest, UpdateFolderRequest,
};
use crate::modules::credential::service::{
    AddFieldRequest, CopyFieldRequest, CreateCredentialRequest, CredentialListPage,
    CredentialReference, CredentialService, CustomFieldInput, DuplicateCredentialRequest,
    ListCredentialsRequest, RemoveCredentialRequest, RenameCredentialRequest, RevealFieldRequest,
    RevealedFieldValue, TemplateValueInput, UpdateCredentialRequest, UpdateCustomFieldLabelRequest,
    UpdateFieldRequest,
};
use crate::modules::credential::tags::{CreateTagRequest, TagService, UpdateTagRequest};
use crate::modules::environment::EnvironmentService;
use crate::modules::execution::ExecutionService;
use crate::modules::key::{KeyContextRequest, KeyService};
use crate::modules::note::{
    CreateNoteRequest, ListNotesRequest, NoteFormat, NoteReference, NoteSensitivity, NoteService,
    UpdateNoteRequest,
};
use crate::modules::project::ProjectService;
use crate::modules::security::SecurityService;
use crate::security::secrets::SecretString;

use crate::core::errors::AppError;

use super::keymap::{
    details_action, navigation_action, normal_action, notes_action, security_action,
};
use super::note_editor::{EditResult, NoteTextEditor};
use super::state::{
    AppState, ConfirmAction, ConfirmDialog, CreateFlow, Dialog, KeyFlow, KeyFlowKind, KeyFlowStep,
    ListPicker, MAX_DESCRIPTION_CHARS, MAX_KEY_PATH_CHARS, MAX_NAME_CHARS, MAX_PALETTE_QUERY_CHARS,
    MAX_VALUE_CHARS, Mode, MultilineAction, NoteEditor, PAGE_SIZE, PaletteState, Pane,
    PickerPurpose, RevealState, TextAction, TextDialog, TuiAction, TypePicker, View, clamp_offset,
    filter_palette, move_to_edge, next_page_offset, palette_entries, prev_page_offset,
    push_bounded, relabel_supported,
};
use super::theme::Theme;
use super::{TuiOptions, screens};

/// Idle period after which the session locks itself.
const IDLE_LOCK: Duration = Duration::from_secs(300);
/// Quiet period after the last search keystroke before the list is refreshed.
/// Each refresh is a full authoritative vault read, so typing must not pay one
/// per character.
const SEARCH_DEBOUNCE: Duration = Duration::from_millis(150);
/// Clipboard auto-clear delay requested for copies.
const CLIPBOARD_CLEAR_SECONDS: u64 = 45;

/// Non-secret routing context shared by key/security service calls. MongoDB
/// URIs are intentionally not collected by this TUI path; Mongo-backed key
/// mutations fail closed through the service's typed validation error.
#[derive(Debug, Clone)]
pub(crate) struct KeyContext {
    pub(crate) profile_id: Option<String>,
    pub(crate) config_dir: Option<String>,
    pub(crate) key_file_override: Option<String>,
    pub(crate) allow_insecure_transport: bool,
}

impl KeyContext {
    /// Builds one invocation-scoped typed request. The request owns no cached
    /// key material; passphrases are supplied per operation by the flow.
    fn request(&self) -> KeyContextRequest {
        KeyContextRequest {
            profile_id: self.profile_id.clone(),
            config_dir: self.config_dir.clone(),
            key_file_override: self.key_file_override.clone(),
            mongo_uri: None,
            allow_insecure_transport: self.allow_insecure_transport,
        }
    }
}

/// Shared service bundle. Constructed over the same composed services by the
/// caller so credential, organization, key, and security operations all flow
/// through the one shared engine; no TUI-local business logic exists.
pub(crate) struct OrgServices {
    pub(crate) folders: FolderService,
    pub(crate) tags: TagService,
    pub(crate) notes: NoteService,
    pub(crate) keys: Arc<KeyService>,
    pub(crate) security: Arc<SecurityService>,
    pub(crate) projects: Arc<ProjectService>,
    pub(crate) environments: Arc<EnvironmentService>,
    pub(crate) usage: Arc<UsageService>,
    pub(crate) execution: Arc<ExecutionService>,
    pub(crate) key_context: KeyContext,
}

/// Why the event loop ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExitReason {
    /// Operator quit.
    Quit,
    /// Operator requested lock or the idle timeout fired.
    Locked,
}

/// Restores terminal state best-effort on drop, including error paths.
struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn enter() -> std::io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = std::io::stdout();
        execute!(stdout, EnterAlternateScreen, EnableBracketedPaste)?;
        Ok(Self {
            terminal: Terminal::new(CrosstermBackend::new(stdout))?,
        })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = execute!(
            self.terminal.backend_mut(),
            DisableBracketedPaste,
            LeaveAlternateScreen
        );
        let _ = disable_raw_mode();
        let _ = self.terminal.show_cursor();
    }
}

/// Runs the credential manager until quit or lock.
pub(crate) fn run(
    service: &CredentialService,
    org: &OrgServices,
    options: TuiOptions,
) -> Result<ExitReason, AppError> {
    let theme = Theme::resolve(options.theme, options.ascii, options.color);
    let mut guard =
        TerminalGuard::enter().map_err(|error| AppError::unclassified(error.to_string()))?;
    let status = service.status().map_err(|error| app_error(&error))?;
    let mut state = AppState::new(status.vault_id.clone());
    state.template_names = service
        .list_templates()
        .iter()
        .map(|template| (template.id.clone(), template.display_name.clone()))
        .collect();
    refresh_list_and_details(service, &mut state);
    refresh_org(org, &mut state);
    refresh_security(org, &mut state);
    state.transitions = super::transition::transitions_enabled(options.color);
    let mut last_activity = Instant::now();
    // Redraw only when input changed state: idle timeouts must not re-render
    // (and re-parse) the whole frame twice a second.
    let mut dirty = true;

    while !state.quit && !state.lock_requested {
        if dirty {
            guard
                .terminal
                .draw(|frame| screens::render(frame, &state, theme))
                .map_err(|error| AppError::unclassified(error.to_string()))?;
            dirty = false;
        }
        // Block until terminal input, the pending-search debounce deadline, or
        // the idle-lock deadline. Input wakes the poll immediately, so there is
        // no reason to wake twice a second just to re-check elapsed time.
        let idle_wait = IDLE_LOCK.saturating_sub(last_activity.elapsed());
        let search_wait = state.search_pending.map_or(idle_wait, |started| {
            idle_wait.min(SEARCH_DEBOUNCE.saturating_sub(started.elapsed()))
        });
        // A running workspace transition is the only reason to wake before
        // the next input or deadline; once it ends no timer remains, so idle
        // CPU stays at zero.
        let wait = state.transition.as_ref().map_or(search_wait, |transition| {
            search_wait.min(transition.remaining())
        });
        if !event::poll(wait).map_err(|error| AppError::unclassified(error.to_string()))? {
            if state
                .transition
                .as_ref()
                .is_some_and(|transition| !transition.active())
            {
                state.transition = None;
                dirty = true;
                continue;
            }
            if state.transition.is_some() {
                dirty = true;
                continue;
            }
            if state.search_pending.is_some() {
                state.search_pending = None;
                refresh_list_and_details(service, &mut state);
                dirty = true;
            } else {
                state.lock_requested = true;
            }
            continue;
        }
        match event::read().map_err(|error| AppError::unclassified(error.to_string()))? {
            Event::Key(key) => {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                last_activity = Instant::now();
                handle_key(service, org, &mut state, key);
                dirty = true;
            }
            Event::Paste(text) => {
                last_activity = Instant::now();
                handle_editor_paste(&mut state, text);
                dirty = true;
            }
            Event::Resize(_, _) => {
                last_activity = Instant::now();
                state.handle_resize();
                dirty = true;
            }
            _ => {}
        }
    }
    Ok(if state.lock_requested {
        ExitReason::Locked
    } else {
        ExitReason::Quit
    })
}

/// Whether a key event represents plain text input. Control/alt/super
/// combinations are commands or terminal shortcuts, never literal characters.
fn plain_text_modifiers(modifiers: event::KeyModifiers) -> bool {
    modifiers.is_empty() || modifiers == event::KeyModifiers::SHIFT
}

/// Appends one text character to a bounded input buffer when the key event is
/// unmodified (or shift-modified) text, returning `true` only when the buffer
/// actually accepted the character. Control/alt/super-modified input is
/// rejected rather than typed: those combinations are terminal or command
/// shortcuts, never literal text. Control characters and input past the bound
/// are dropped by the bounded input rule. This is the single input rule
/// shared by every text dialog and the command palette.
fn text_input_char(buffer: &mut String, key: KeyEvent, bound: usize) -> bool {
    if let KeyCode::Char(ch) = key.code
        && plain_text_modifiers(key.modifiers)
    {
        let before = buffer.len();
        push_bounded(buffer, ch, bound);
        return buffer.len() != before;
    }
    false
}

/// Reads one authoritative page from the shared service at the state's
/// current bounded offset. The service re-reads and re-authenticates the
/// vault payload on every call, so a refresh is never process-local cache.
fn fetch_page(
    service: &CredentialService,
    state: &AppState,
) -> Result<CredentialListPage, CredentialError> {
    service.list_credentials(&ListCredentialsRequest {
        vault_id: None,
        case_sensitive: false,
        query: if state.query.is_empty() {
            None
        } else {
            Some(state.query.clone())
        },
        template_id: None,
        tags: state.org.tag_filter.clone(),
        tag_match: if state.org.tag_match_all {
            TagMatch::All
        } else {
            TagMatch::Any
        },
        without_tags: false,
        folder: state.org.folder_filter.as_ref().map(|(id, _)| id.clone()),
        unfiled: state.org.unfiled_only,
        include_descendants: true,
        include_removed: false,
        sort: CredentialSort::Name,
        direction: SortDirection::Ascending,
        offset: state.offset,
        limit: PAGE_SIZE,
    })
}

fn refresh_list(service: &CredentialService, state: &mut AppState) {
    let selected_id = state
        .selected_summary()
        .map(|summary| summary.id.as_str().to_owned());
    let mut page = match fetch_page(service, state) {
        Ok(page) => page,
        Err(error) => {
            state.set_status(error.to_string(), true);
            return;
        }
    };
    // External mutations or removals can invalidate the current offset: when
    // the authoritative total no longer reaches it, clamp to the last valid
    // page start and re-read that page exactly once. The clamped offset is
    // valid by construction for the reported total, so this cannot loop.
    if page.items.is_empty() && state.offset > 0 && page.total > 0 {
        state.offset = clamp_offset(state.offset, page.total, PAGE_SIZE);
        if let Ok(repaged) = fetch_page(service, state) {
            page = repaged;
        }
    }
    state.credentials = page.items;
    state.total = page.total;
    // Selection follows the previously selected stable credential id when it
    // is still visible on the page; otherwise the row index is clamped into
    // range. Details belonging to a credential that is no longer selected are
    // invalidated rather than left stale beside the wrong row.
    if let Some(id) = selected_id.as_deref() {
        if let Some(index) = state
            .credentials
            .iter()
            .position(|item| item.id.as_str() == id)
        {
            state.selected = index;
        } else {
            state.clamp_selection();
        }
    } else {
        state.clamp_selection();
    }
    let selection_changed =
        selected_id.as_deref() != state.selected_summary().map(|summary| summary.id.as_str());
    if selection_changed {
        state.details = None;
    }
}

fn refresh_details(service: &CredentialService, state: &mut AppState) {
    let Some(summary) = state.selected_summary() else {
        state.details = None;
        return;
    };
    let reference = CredentialReference::Id(summary.id.as_str().to_owned());
    match service.get_credential_details(None, &reference) {
        Ok(details) => {
            state.details = Some(details);
            state.clamp_field_index();
        }
        Err(error) => {
            state.details = None;
            state.set_status(error.to_string(), true);
        }
    }
}

/// Refreshes the list, then reloads details only when the authoritative page
/// just read shows the selected credential changed. The list read already
/// re-authenticated the payload, so an unchanged revision means the loaded
/// projection is current and a second full vault decrypt would repeat
/// identical work. Selection changes and mutations still reload details.
fn refresh_list_and_details(service: &CredentialService, state: &mut AppState) {
    refresh_list(service, state);
    let current = state
        .details
        .as_ref()
        .zip(state.selected_summary())
        .is_some_and(|(details, summary)| {
            details.id.as_str() == summary.id.as_str() && details.revision == summary.revision
        });
    if !current {
        refresh_details(service, state);
    }
}

/// Reloads folder tree, tags, and notes from the shared services.
fn refresh_org(org: &OrgServices, state: &mut AppState) {
    match org.folders.tree(None) {
        Ok(tree) => state.org.rebuild_rows(&tree),
        Err(error) => state.set_status(error.to_string(), true),
    }
    match org.tags.list(None, None) {
        Ok(tags) => {
            state.org.tags = tags;
            state.org.clamp_tag_selection();
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
    refresh_notes(org, state);
}

/// Reloads the notes projection, applying the attached-credential filter.
fn refresh_notes(org: &OrgServices, state: &mut AppState) {
    let credential = state
        .org
        .note_credential_filter
        .as_ref()
        .map(|(id, _)| CredentialReference::Id(id.clone()));
    let result = org.notes.list(&ListNotesRequest {
        vault_id: None,
        credential,
        folder: None,
        tags: vec![],
        pinned_only: false,
        query: None,
        include_archived: false,
        limit: 100,
    });
    match result {
        Ok(notes) => {
            state.org.notes = notes;
            if state.org.notes.is_empty() {
                state.org.note_selected = 0;
            } else if state.org.note_selected >= state.org.notes.len() {
                state.org.note_selected = state.org.notes.len() - 1;
            }
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
}

/// Loads the read-only security inspection without clearing prior verified
/// results. Inspection is intentionally unauthenticated; only the explicit
/// verify actions below produce verification receipts.
fn load_security_inspection(org: &OrgServices, state: &mut AppState) {
    match org.security.inspect(&org.key_context.request()) {
        Ok(inspection) => {
            state.security.inspection = Some(inspection);
            state.security.error = None;
        }
        Err(error) => {
            state.security.inspection = None;
            state.security.error = Some(error.to_string());
        }
    }
}

/// Reloads security status and clears stale verification receipts. A fresh
/// inspection is authoritative for the current files, so prior verification
/// results must not remain beside potentially changed key material.
fn refresh_security(org: &OrgServices, state: &mut AppState) {
    state.security.key_verification = None;
    state.security.integrity_verification = None;
    state.security.operation_receipt = None;
    state.security.flow = None;
    state.security.scroll.set(0);
    load_security_inspection(org, state);
}

fn selected_reference(state: &AppState) -> Option<CredentialReference> {
    state
        .selected_summary()
        .map(|summary| CredentialReference::Id(summary.id.as_str().to_owned()))
}

fn selected_revision(state: &AppState) -> Option<u64> {
    state.details.as_ref().map(|details| details.revision)
}

/// Builds a typed `FieldValueInput` from a text buffer for the given type.
fn input_from_text(
    field_type: CredentialFieldType,
    sensitive: bool,
    text: &str,
) -> Result<FieldValueInput, CredentialError> {
    if field_type.uses_multiple_cardinality() {
        return match field_type {
            CredentialFieldType::RecoveryCodes => Ok(FieldValueInput::RecoveryCodes(
                text.lines()
                    .map(|line| SecretString::new(line.to_owned()))
                    .collect(),
            )),
            CredentialFieldType::EnvironmentMap => {
                let mut entries = Vec::new();
                for line in text.lines() {
                    let Some((key, value)) = line.split_once('=') else {
                        return Err(CredentialError::Validation(
                            "environment-map entries use KEY=VALUE lines".to_owned(),
                        ));
                    };
                    entries.push(EnvironmentMapEntryInput {
                        key: key.trim().to_owned(),
                        value: if sensitive {
                            EnvironmentMapValueInput::Secret(SecretString::new(value.to_owned()))
                        } else {
                            EnvironmentMapValueInput::Text(value.to_owned())
                        },
                    });
                }
                Ok(FieldValueInput::EnvironmentMap(entries))
            }
            _ => Err(CredentialError::Validation(
                "unsupported multi-value field type".to_owned(),
            )),
        };
    }
    match field_type {
        CredentialFieldType::Number => text
            .trim()
            .parse::<f64>()
            .map(FieldValueInput::Number)
            .map_err(|_| CredentialError::Validation("value must be a number".to_owned())),
        CredentialFieldType::Boolean => match text.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" | "1" => Ok(FieldValueInput::Boolean(true)),
            "false" | "no" | "0" => Ok(FieldValueInput::Boolean(false)),
            _ => Err(CredentialError::Validation(
                "value must be true or false".to_owned(),
            )),
        },
        _ if sensitive => Ok(FieldValueInput::Secret(SecretString::new(text.to_owned()))),
        _ => Ok(FieldValueInput::Text(text.to_owned())),
    }
}

fn open_text_dialog(
    state: &mut AppState,
    title: impl Into<String>,
    masked: bool,
    bound: usize,
    action: TextAction,
) {
    let return_mode = if state.mode == Mode::ConfirmDialog {
        Mode::Normal
    } else {
        state.mode
    };
    state.dialog = Some(Dialog::Text(TextDialog {
        title: title.into(),
        buffer: Zeroizing::default(),
        masked,
        bound,
        cursor: 0,
        action,
        return_mode,
    }));
    state.mode = Mode::ConfirmDialog;
}

fn open_confirm(
    state: &mut AppState,
    title: impl Into<String>,
    lines: Vec<String>,
    action: ConfirmAction,
) {
    let return_mode = if state.mode == Mode::ConfirmDialog {
        Mode::Normal
    } else {
        state.mode
    };
    state.dialog = Some(Dialog::Confirm(ConfirmDialog {
        title: title.into(),
        lines,
        action,
        return_mode,
    }));
    state.mode = Mode::ConfirmDialog;
}

fn handle_key(service: &CredentialService, org: &OrgServices, state: &mut AppState, key: KeyEvent) {
    // Top-level mode switching is presentation-only and deliberately global
    // to the normal/detail focus, but never while the run builder owns an
    // unsaved draft.
    if !security_owns_key(state, key.code)
        && matches!(state.mode, Mode::Normal | Mode::Details)
        && state.projects.run.is_none()
        && let Some(action) = mode_action_for_key(key.code)
    {
        dispatch(service, org, state, action);
        return;
    }
    match state.mode {
        Mode::Help => handle_help_key(state, key.code),
        Mode::RevealView => handle_reveal_key(service, org, state, key),
        Mode::ConfirmDialog => handle_dialog_key(service, org, state, key),
        Mode::Create => handle_create_key(service, state, key),
        Mode::Search => handle_search_key(service, state, key),
        Mode::Normal => handle_normal_key(service, org, state, key),
        Mode::Details => handle_details_key(service, org, state, key),
        Mode::Palette => handle_palette_key(service, org, state, key),
    }
}

/// The security view owns `S` as its return key: global navigation opens
/// Security, but cannot close it. Every other global destination remains
/// available from Security.
fn security_owns_key(state: &AppState, code: KeyCode) -> bool {
    state.org.view == View::Security
        && matches!(state.mode, Mode::Normal | Mode::Details)
        && code == KeyCode::Char('S')
}

/// Help overlay keys. The overlay scrolls because the full key map is taller
/// than the 80x24 minimum terminal; the close hint stays pinned by the
/// renderer, so scrolling can never hide the way out.
fn handle_help_key(state: &mut AppState, code: KeyCode) {
    match code {
        KeyCode::Esc | KeyCode::Char('q' | '?') => state.mode = Mode::Normal,
        KeyCode::Char('j') | KeyCode::Down => {
            state.help_scroll.set(
                state
                    .help_scroll
                    .get()
                    .saturating_add(1)
                    .min(state.help_scroll_max.get()),
            );
        }
        KeyCode::Char('k') | KeyCode::Up => {
            state
                .help_scroll
                .set(state.help_scroll.get().saturating_sub(1));
        }
        KeyCode::PageDown => {
            state.help_scroll.set(
                state
                    .help_scroll
                    .get()
                    .saturating_add(10)
                    .min(state.help_scroll_max.get()),
            );
        }
        KeyCode::PageUp => {
            state
                .help_scroll
                .set(state.help_scroll.get().saturating_sub(10));
        }
        KeyCode::Home => state.help_scroll.set(0),
        KeyCode::End => state.help_scroll.set(state.help_scroll_max.get()),
        _ => {}
    }
}

/// Top-level workspace and usage switching. These keys are handled before
/// view-specific routing so they work from every focus, and the descriptors in
/// [`super::keymap`] are the same ones rendered by the header and help overlay.
fn mode_action_for_key(code: KeyCode) -> Option<TuiAction> {
    let KeyCode::Char(character) = code else {
        return None;
    };
    navigation_action(character)
}

/// Key handling for the tag inventory. Tag mutations reuse the same typed
/// service actions as the command palette; the inventory only holds
/// non-secret tag metadata.
fn handle_tags_key(
    service: &CredentialService,
    org: &OrgServices,
    state: &mut AppState,
    key: KeyEvent,
) {
    let count = state.org.tags.len();
    match key.code {
        KeyCode::Esc => switch_workspace(org, state, View::Credentials),
        KeyCode::Char('j') | KeyCode::Down => {
            if state.org.tag_selected + 1 < count {
                state.org.tag_selected += 1;
            }
        }
        KeyCode::Char('k') | KeyCode::Up => {
            state.org.tag_selected = state.org.tag_selected.saturating_sub(1);
        }
        KeyCode::Char('g') => move_to_edge(&mut state.org.tag_selected, count, false),
        KeyCode::Char('G') => move_to_edge(&mut state.org.tag_selected, count, true),
        KeyCode::Enter => {
            let Some(tag) = state.org.selected_tag().cloned() else {
                return;
            };
            if !state.org.tag_filter.iter().any(|name| name == &tag.name) {
                state.org.tag_filter.push(tag.name.clone());
            }
            state.offset = 0;
            switch_workspace(org, state, View::Credentials);
            refresh_list_and_details(service, state);
            state.set_status(format!("Filtering by tag '{}'.", tag.name), false);
        }
        KeyCode::Char('n') => dispatch(service, org, state, TuiAction::CreateTag),
        KeyCode::Char('m') => {
            let Some(tag) = state.org.selected_tag().cloned() else {
                return;
            };
            state.org.pending.clone_from(&tag.id);
            state.org.pending_revision = tag.revision;
            state.dialog = Some(Dialog::Text(TextDialog {
                title: format!("Rename tag '{}'", tag.name),
                buffer: Zeroizing::new(tag.name.clone()),
                masked: false,
                bound: MAX_NAME_CHARS,
                action: TextAction::RenameTag,
                return_mode: state.mode,
                cursor: tag.name.len(),
            }));
            state.mode = Mode::ConfirmDialog;
        }
        KeyCode::Char('D') | KeyCode::Delete => {
            let Some(tag) = state.org.selected_tag().cloned() else {
                return;
            };
            state.org.pending.clone_from(&tag.name);
            state.org.pending_revision = tag.revision;
            open_confirm(
                state,
                "Remove tag",
                vec![
                    format!("Remove tag '{}' everywhere?", tag.name),
                    format!(
                        "Used by {} credential(s) and {} note(s).",
                        tag.usage_count, tag.note_usage_count
                    ),
                    "Associations are removed; credentials and notes are preserved.".to_owned(),
                ],
                ConfirmAction::RemoveTag,
            );
        }
        KeyCode::Char('a') => dispatch(service, org, state, TuiAction::ToggleTagMatch),
        KeyCode::Char('T') => dispatch(service, org, state, TuiAction::AddTagFilter),
        KeyCode::Char('L') => dispatch(service, org, state, TuiAction::LockAndExit),
        KeyCode::Char('?') => dispatch(service, org, state, TuiAction::ShowHelp),
        KeyCode::Char('S') => dispatch(service, org, state, TuiAction::OpenSecurityView),
        _ => {}
    }
}

/// Action-key mapping for the credential-list focus. These delegates keep
/// routing and help on the same descriptors.
fn normal_action_for_key(code: KeyCode) -> Option<TuiAction> {
    normal_action(code)
}

/// Action-key mapping for the notes view.
fn notes_action_for_key(code: KeyCode) -> Option<TuiAction> {
    notes_action(code)
}

/// Action-key mapping for the details/fields focus.
fn details_action_for_key(code: KeyCode) -> Option<TuiAction> {
    details_action(code)
}

/// Action-key mapping for the security overview. Workflow keys open the same
/// masked-input flows as palette rows; no key path bypasses confirmation.
fn security_action_for_key(code: KeyCode) -> Option<TuiAction> {
    security_action(code)
}

fn handle_normal_key(
    service: &CredentialService,
    org: &OrgServices,
    state: &mut AppState,
    key: KeyEvent,
) {
    if state.org.view == View::Security {
        handle_security_key(service, org, state, key);
        return;
    }
    // Pane cycling belongs to the credential workspace; project, usage, and
    // notes views own their Tab semantics and must receive the event.
    if state.org.view == View::Credentials {
        match key.code {
            KeyCode::Tab => {
                dispatch(service, org, state, TuiAction::CyclePane);
                return;
            }
            KeyCode::BackTab => {
                dispatch(service, org, state, TuiAction::CyclePaneBack);
                return;
            }
            _ => {}
        }
    }
    if state.org.view == View::Credentials && state.org.pane == Pane::Tree {
        handle_tree_key(service, org, state, key);
        return;
    }
    if matches!(
        state.org.view,
        View::CredentialsDashboard | View::ProjectsDashboard
    ) {
        super::dashboard::handle_key(org, state, key);
        return;
    }
    if state.org.view == View::Projects {
        super::projects::handle_key(org, state, key);
        return;
    }
    if state.org.view == View::Usage {
        super::usage::handle_key(org, state, key);
        return;
    }
    if state.org.view == View::Tags {
        handle_tags_key(service, org, state, key);
        return;
    }
    if state.org.view == View::Notes {
        handle_notes_key(service, org, state, key);
        return;
    }
    match key.code {
        KeyCode::Char('j') | KeyCode::Down => {
            state.select_next();
            refresh_details(service, state);
        }
        KeyCode::Char('k') | KeyCode::Up => {
            state.select_prev();
            refresh_details(service, state);
        }
        KeyCode::Char('g') => {
            move_to_edge(&mut state.selected, state.credentials.len(), false);
            refresh_details(service, state);
        }
        KeyCode::Char('G') => {
            move_to_edge(&mut state.selected, state.credentials.len(), true);
            refresh_details(service, state);
        }
        KeyCode::Enter => {
            if state.details.is_some() {
                state.mode = Mode::Details;
            }
        }
        KeyCode::Char(':') => open_palette(state),
        _ => {
            if let Some(action) = normal_action_for_key(key.code) {
                dispatch(service, org, state, action);
            }
        }
    }
}

/// Security-view navigation. Workflow actions dispatch through the same
/// `TuiAction` path as palette rows and always pass through masked input plus
/// explicit confirmation before touching key material.
fn handle_security_key(
    service: &CredentialService,
    org: &OrgServices,
    state: &mut AppState,
    key: KeyEvent,
) {
    match key.code {
        KeyCode::Esc => dispatch(service, org, state, TuiAction::CloseSecurityView),
        KeyCode::Char('j') | KeyCode::Down => state.security.scroll_by(1),
        KeyCode::Char('k') | KeyCode::Up => state.security.scroll_by(-1),
        KeyCode::PageDown => state.security.scroll_by(10),
        KeyCode::PageUp => state.security.scroll_by(-10),
        KeyCode::Home => state.security.scroll_to_edge(false),
        KeyCode::End => state.security.scroll_to_edge(true),
        KeyCode::Char(':') => open_palette(state),
        _ => {
            if let Some(action) = security_action_for_key(key.code) {
                dispatch(service, org, state, action);
            }
        }
    }
}

/// Folder-tree navigation keys: expand/collapse, nested movement, filter.
fn handle_tree_key(
    service: &CredentialService,
    org: &OrgServices,
    state: &mut AppState,
    key: KeyEvent,
) {
    match key.code {
        KeyCode::Char('j') | KeyCode::Down => {
            if state.org.tree_selected + 1 < state.org.tree_rows.len() {
                state.org.tree_selected += 1;
            }
        }
        KeyCode::Char('k') | KeyCode::Up => {
            state.org.tree_selected = state.org.tree_selected.saturating_sub(1);
        }
        KeyCode::Char('g') => move_to_edge(
            &mut state.org.tree_selected,
            state.org.tree_rows.len(),
            false,
        ),
        KeyCode::Char('G') => move_to_edge(
            &mut state.org.tree_selected,
            state.org.tree_rows.len(),
            true,
        ),
        KeyCode::Char('l') | KeyCode::Right => {
            if let Some(row) = state.org.selected_row()
                && row.has_children
            {
                state.org.expanded.insert(row.id.clone());
                reload_tree(org, state);
            }
        }
        KeyCode::Char('h') | KeyCode::Left => {
            if let Some(row) = state.org.selected_row() {
                if row.expanded {
                    state.org.expanded.remove(&row.id.clone());
                    reload_tree(org, state);
                } else if let Some(parent) = row.parent_id.clone()
                    && let Some(index) = state.org.tree_rows.iter().position(|r| r.id == parent)
                {
                    state.org.tree_selected = index;
                }
            }
        }
        KeyCode::Enter | KeyCode::Char(' ') => {
            dispatch(service, org, state, TuiAction::FilterByFolder);
        }
        KeyCode::Char(':') => open_palette(state),
        _ => {
            if let Some(action) = normal_action_for_key(key.code) {
                dispatch(service, org, state, action);
            }
        }
    }
}

/// Secure-notes view keys. Creation/editing operations dispatch through the
/// same action paths as the palette; navigation is local selection movement.
fn handle_notes_key(
    service: &CredentialService,
    org: &OrgServices,
    state: &mut AppState,
    key: KeyEvent,
) {
    match key.code {
        KeyCode::Char('j') | KeyCode::Down => {
            if state.org.note_selected + 1 < state.org.notes.len() {
                state.org.note_selected += 1;
            }
        }
        KeyCode::Char('k') | KeyCode::Up => {
            state.org.note_selected = state.org.note_selected.saturating_sub(1);
        }
        KeyCode::Char('g') => {
            move_to_edge(&mut state.org.note_selected, state.org.notes.len(), false);
        }
        KeyCode::Char('G') => {
            move_to_edge(&mut state.org.note_selected, state.org.notes.len(), true);
        }
        KeyCode::Tab | KeyCode::BackTab | KeyCode::Char('b') => {
            state.org.pane = match state.org.pane {
                Pane::Details => Pane::List,
                _ => Pane::Details,
            };
        }
        KeyCode::Esc if state.org.pane == Pane::Details => state.org.pane = Pane::List,
        KeyCode::Char(':') => open_palette(state),
        _ => {
            if let Some(action) = notes_action_for_key(key.code) {
                dispatch(service, org, state, action);
            }
        }
    }
}

/// Rebuilds tree rows after expand-state changes without discarding filters.
fn reload_tree(org: &OrgServices, state: &mut AppState) {
    if let Ok(tree) = org.folders.tree(None) {
        state.org.rebuild_rows(&tree);
    }
}

fn handle_details_key(
    service: &CredentialService,
    org: &OrgServices,
    state: &mut AppState,
    key: KeyEvent,
) {
    let field_count = state
        .details
        .as_ref()
        .map_or(0, |details| details.fields.len());
    match key.code {
        KeyCode::Esc | KeyCode::Char('h') | KeyCode::Left => state.mode = Mode::Normal,
        KeyCode::Char('j') | KeyCode::Down => state.field_next(),
        KeyCode::Char('k') | KeyCode::Up => state.field_prev(),
        KeyCode::Char('g') => move_to_edge(&mut state.field_index, field_count, false),
        KeyCode::Char('G') => move_to_edge(&mut state.field_index, field_count, true),
        KeyCode::Char(':') => open_palette(state),
        KeyCode::Tab => dispatch(service, org, state, TuiAction::CyclePane),
        KeyCode::BackTab => dispatch(service, org, state, TuiAction::CyclePaneBack),
        _ => {
            if let Some(action) = details_action_for_key(key.code) {
                dispatch(service, org, state, action);
            }
        }
    }
}

/// Switches the top-level workspace. This changes presentation state only:
/// profile, vault, authentication, and cryptographic context are untouched.
/// Credential and project navigation state live in separate structs and are
/// preserved across switches. Revealed plaintext and transient drafts are
/// dropped; an unsaved note editor blocks the switch rather than being
/// silently discarded.
pub(crate) fn switch_workspace(org: &OrgServices, state: &mut AppState, target: View) {
    if !apply_workspace_switch(state, target) {
        return;
    }
    match target {
        View::Projects => super::projects::refresh(org, state),
        View::Usage => {
            super::projects::refresh(org, state);
            super::usage::refresh(org, state);
        }
        View::CredentialsDashboard | View::ProjectsDashboard => {
            super::dashboard::refresh(org, state);
        }
        View::Notes => refresh_notes(org, state),
        View::Tags => refresh_org(org, state),
        View::Credentials | View::Security => {}
    }
}

/// Pure presentation half of a workspace switch. Returns whether the switch
/// was applied. Credential and project navigation state live in separate
/// structs, so switching never loses either side's selection or filters.
fn apply_workspace_switch(state: &mut AppState, target: View) -> bool {
    if state.org.view == target {
        return false;
    }
    let editor_is_dirty =
        matches!(&state.dialog, Some(Dialog::NoteEditor(editor)) if editor.has_unsaved_changes());
    if editor_is_dirty {
        state.set_status(
            "Save or discard the note edit (Esc) before switching workspace.",
            true,
        );
        return false;
    }
    if target == View::Usage {
        state.usage.return_view = state.org.view;
    }
    clear_transient_overlays(state);
    state.mode = Mode::Normal;
    state.org.view = target;
    state.org.pane = Pane::List;
    state.begin_transition();
    true
}

/// Drops every transient overlay and staged buffer. Revealed plaintext and
/// typed secret buffers never survive a mode switch or a resize.
fn clear_transient_overlays(state: &mut AppState) {
    state.reveal = None;
    state.create = None;
    state.dialog = None;
    state.palette = None;
    // Staged import/variable buffers may hold plaintext secrets.
    state.projects.clear_pending();
}

/// Central action dispatcher. Keybindings and command-palette rows both
/// resolve to `TuiAction` variants and converge here, so a palette row can
/// never diverge from or bypass the keybinding action path.
#[allow(clippy::too_many_lines)] // Flat action router; each arm delegates to one service operation.
fn dispatch(
    service: &CredentialService,
    org: &OrgServices,
    state: &mut AppState,
    action: TuiAction,
) {
    match action {
        TuiAction::Quit => state.quit = true,
        TuiAction::LockAndExit => state.lock_requested = true,
        TuiAction::ShowHelp => {
            state.help_scroll.set(0);
            state.mode = Mode::Help;
        }
        TuiAction::OpenSecurityView => {
            if state.org.view != View::Security {
                state.security.return_view = state.org.view;
                state.org.view = View::Security;
                state.org.pane = Pane::List;
                state.mode = Mode::Normal;
                refresh_security(org, state);
                state.set_status("Security overview loaded.", false);
            }
        }
        TuiAction::CloseSecurityView => {
            if state.org.view == View::Security {
                state.org.view = state.security.return_view;
                state.org.pane = Pane::List;
                state.mode = Mode::Normal;
                match state.org.view {
                    View::Notes => refresh_notes(org, state),
                    View::Tags => refresh_org(org, state),
                    View::Projects => super::projects::refresh(org, state),
                    View::CredentialsDashboard | View::ProjectsDashboard => {
                        super::dashboard::refresh(org, state);
                    }
                    View::Credentials | View::Security | View::Usage => {
                        refresh_list_and_details(service, state);
                    }
                }
                state.set_status("Returned to the previous view.", false);
            }
        }
        TuiAction::RefreshSecurity => {
            refresh_security(org, state);
            state.set_status("Security status refreshed.", false);
        }
        TuiAction::ToggleSecurityDetails => {
            state.security.details_expanded = !state.security.details_expanded;
            state.set_status(
                if state.security.details_expanded {
                    "Technical security details shown."
                } else {
                    "Technical security details hidden."
                },
                false,
            );
        }
        TuiAction::VerifyIntegrity => start_key_flow(
            state,
            KeyFlowKind::VerifyIntegrity,
            KeyFlowStep::CurrentPassphrase,
        ),
        TuiAction::VerifyKeyFile => start_key_flow(
            state,
            KeyFlowKind::VerifyKeyFile,
            KeyFlowStep::CurrentPassphrase,
        ),
        TuiAction::ChangeKeyPassphrase => start_key_flow(
            state,
            KeyFlowKind::ChangePassphrase,
            KeyFlowStep::CurrentPassphrase,
        ),
        TuiAction::CopyProtectedKey => start_key_flow(
            state,
            KeyFlowKind::CopyProtectedKey,
            KeyFlowStep::DestinationPath,
        ),
        TuiAction::CreateShareKey => start_key_flow(
            state,
            KeyFlowKind::CreateShareKey,
            KeyFlowStep::DestinationPath,
        ),
        TuiAction::StartSearch => {
            state.query.clear();
            state.mode = Mode::Search;
        }
        TuiAction::RefreshList => {
            refresh_list_and_details(service, state);
            state.set_status("Refreshed.", false);
        }
        TuiAction::CreateCredential => start_create(service, state),
        TuiAction::RenameCredential => start_rename(state),
        TuiAction::EditDescription => start_edit_description(state),
        TuiAction::DuplicateCredential => start_duplicate(state),
        TuiAction::RemoveCredential => start_remove(state),
        TuiAction::AddCustomField => start_add_field(state),
        TuiAction::EditFieldValue => start_edit_field_value(state),
        TuiAction::ClearFieldValue => start_clear_field_value(state),
        TuiAction::RelabelField => start_relabel_field(state),
        TuiAction::RevealField => reveal_action(service, state),
        TuiAction::CopyField => copy_action(service, state),
        TuiAction::NextPage => change_page(service, state, PageStep::Next),
        TuiAction::PrevPage => change_page(service, state, PageStep::Prev),
        TuiAction::CyclePane => {
            state.org.pane = state.org.pane.next();
            if state.org.pane == Pane::Details && state.details.is_some() {
                state.mode = Mode::Details;
            } else {
                state.mode = Mode::Normal;
            }
        }
        TuiAction::CyclePaneBack => {
            state.org.pane = state.org.pane.previous();
            if state.org.pane == Pane::Details && state.details.is_some() {
                state.mode = Mode::Details;
            } else {
                state.mode = Mode::Normal;
            }
        }
        TuiAction::ToggleNotesView => {
            clear_transient_overlays(state);
            state.org.view = match state.org.view {
                View::Credentials => View::Notes,
                View::Notes
                | View::Tags
                | View::Security
                | View::Projects
                | View::Usage
                | View::CredentialsDashboard
                | View::ProjectsDashboard => View::Credentials,
            };
            state.org.pane = Pane::List;
            state.mode = Mode::Normal;
            if state.org.view == View::Notes {
                refresh_notes(org, state);
            }
        }
        TuiAction::ToggleProjectsView => {
            clear_transient_overlays(state);
            state.org.view = match state.org.view {
                View::Projects => View::Credentials,
                _ => View::Projects,
            };
            state.org.pane = Pane::List;
            state.mode = Mode::Normal;
            if state.org.view == View::Projects {
                super::projects::refresh(org, state);
            }
        }
        TuiAction::SwitchToCredentialsMode => {
            switch_workspace(org, state, View::Credentials);
            state.org.pane = Pane::List;
            state.mode = Mode::Normal;
            if state.has_org_filters() {
                state.org.folder_filter = None;
                state.org.unfiled_only = false;
                state.org.tag_filter.clear();
                state.offset = 0;
                refresh_list_and_details(service, state);
            }
        }
        TuiAction::SwitchToProjectsMode => switch_workspace(org, state, View::Projects),
        TuiAction::OpenDashboard => {
            let target = super::dashboard::default_view(state);
            switch_workspace(org, state, target);
        }
        TuiAction::SwitchToNotesMode => switch_workspace(org, state, View::Notes),
        TuiAction::SwitchToFolders => {
            switch_workspace(org, state, View::Credentials);
            state.org.pane = Pane::Tree;
            state.mode = Mode::Normal;
        }
        TuiAction::SwitchToTags => switch_workspace(org, state, View::Tags),
        TuiAction::OpenUsageView => {
            let target = if state.org.view == View::Usage {
                state.usage.return_view
            } else {
                View::Usage
            };
            switch_workspace(org, state, target);
        }

        TuiAction::CreateFolder => open_text_dialog(
            state,
            "New folder name (created under the selected tree folder or vault root)".to_owned(),
            false,
            MAX_NAME_CHARS,
            TextAction::CreateFolder,
        ),
        TuiAction::RenameFolder => {
            if state.org.selected_row().is_some() {
                open_text_dialog(
                    state,
                    "New folder name".to_owned(),
                    false,
                    MAX_NAME_CHARS,
                    TextAction::RenameFolder,
                );
            }
        }
        TuiAction::EditFolderDescription => {
            if state.org.selected_row().is_some() {
                open_text_dialog(
                    state,
                    "New folder description".to_owned(),
                    false,
                    MAX_DESCRIPTION_CHARS,
                    TextAction::EditFolderDescription,
                );
            }
        }
        TuiAction::MoveFolder => {
            if let Some(row) = state.org.selected_row() {
                let current = row.id.clone();
                let mut rows = vec![(String::new(), "<vault root>".to_owned())];
                for candidate in &state.org.tree_rows {
                    if candidate.id != current {
                        rows.push((candidate.id.clone(), candidate.path.clone()));
                    }
                }
                open_list_picker(
                    state,
                    "Move folder to parent".to_owned(),
                    rows,
                    PickerPurpose::MoveFolderToParent,
                );
            }
        }
        TuiAction::RemoveFolder => {
            if state.org.selected_row().is_some() {
                open_list_picker(
                    state,
                    "Folder removal strategy".to_owned(),
                    vec![
                        ("empty".to_owned(), "Remove only when empty".to_owned()),
                        (
                            "parent".to_owned(),
                            "Move contents to parent folder".to_owned(),
                        ),
                        ("root".to_owned(), "Move contents to vault root".to_owned()),
                        (
                            "recursive".to_owned(),
                            "Recursively archive folder and contents".to_owned(),
                        ),
                    ],
                    PickerPurpose::FolderRemoveStrategy,
                );
            }
        }
        TuiAction::MoveCredentialsToFolder => {
            if move_targets(state).is_empty() {
                state.set_status("No credentials selected or marked.", true);
                return;
            }
            let mut rows = vec![(String::new(), "<vault root>".to_owned())];
            for candidate in &state.org.tree_rows {
                rows.push((candidate.id.clone(), candidate.path.clone()));
            }
            open_list_picker(
                state,
                "Move credentials to folder".to_owned(),
                rows,
                PickerPurpose::MoveCredentialsToFolder,
            );
        }
        TuiAction::MoveCredentialsToRoot => move_credentials(org, state, None),
        TuiAction::FilterByFolder => {
            let selected_row = state.org.selected_row().cloned();
            if let Some(row) = selected_row {
                state.org.folder_filter = Some((row.id.clone(), row.path.clone()));
                state.org.unfiled_only = false;
                state.offset = 0;
                state.selected = 0;
                state.details = None;
                refresh_list_and_details(service, state);
                state.set_status(format!("Filtered to folder {}.", row.path), false);
            } else {
                state.org.folder_filter = None;
                state.org.unfiled_only = false;
                state.offset = 0;
                refresh_list_and_details(service, state);
                state.set_status("Folder filter cleared.".to_owned(), false);
            }
        }
        TuiAction::FilterUnfiled => {
            state.org.unfiled_only = true;
            state.org.folder_filter = None;
            state.offset = 0;
            refresh_list_and_details(service, state);
            state.set_status("Showing unfiled credentials.".to_owned(), false);
        }
        TuiAction::ClearOrgFilter => {
            state.org.folder_filter = None;
            state.org.unfiled_only = false;
            state.org.tag_filter.clear();
            state.offset = 0;
            refresh_list_and_details(service, state);
            state.set_status("Organization filters cleared.".to_owned(), false);
        }
        TuiAction::ToggleMark => {
            if let Some(summary) = state.selected_summary() {
                let id = summary.id.as_str().to_owned();
                if !state.org.marks.remove(&id) {
                    state.org.marks.insert(id);
                }
                state.set_status(
                    format!("{} credential(s) marked.", state.org.marks.len()),
                    false,
                );
            }
        }
        TuiAction::ClearMarks => {
            state.org.marks.clear();
            state.set_status("Marks cleared.".to_owned(), false);
        }
        TuiAction::CreateTag => open_text_dialog(
            state,
            "New tag name".to_owned(),
            false,
            MAX_NAME_CHARS,
            TextAction::CreateTag,
        ),
        TuiAction::RenameTag => {
            let rows = tag_picker_rows(state);
            if !rows.is_empty() {
                open_list_picker(
                    state,
                    "Rename which tag?".to_owned(),
                    rows,
                    PickerPurpose::AssignTag,
                );
                "rename".clone_into(&mut state.org.pending);
            }
        }
        TuiAction::RemoveTag => {
            let rows = tag_picker_rows(state);
            if !rows.is_empty() {
                open_list_picker(
                    state,
                    "Remove which tag?".to_owned(),
                    rows,
                    PickerPurpose::UnassignTag,
                );
                "remove".clone_into(&mut state.org.pending);
            }
        }
        TuiAction::AssignTag => {
            if state.selected_summary().is_none() {
                return;
            }
            let rows = tag_picker_rows(state);
            if rows.is_empty() {
                state.set_status("No tags defined; create one first.".to_owned(), true);
                return;
            }
            state.org.pending.clear();
            open_list_picker(
                state,
                "Assign tag".to_owned(),
                rows,
                PickerPurpose::AssignTag,
            );
        }
        TuiAction::UnassignTag => {
            if state.selected_summary().is_none() {
                return;
            }
            let rows = tag_picker_rows(state);
            if rows.is_empty() {
                state.set_status("No tags defined.".to_owned(), true);
                return;
            }
            state.org.pending.clear();
            open_list_picker(
                state,
                "Unassign tag".to_owned(),
                rows,
                PickerPurpose::UnassignTag,
            );
        }
        TuiAction::AddTagFilter => {
            let rows = tag_picker_rows(state);
            if rows.is_empty() {
                state.set_status("No tags defined.".to_owned(), true);
                return;
            }
            open_list_picker(
                state,
                "Filter by tag".to_owned(),
                rows,
                PickerPurpose::AddTagFilter,
            );
        }
        TuiAction::ToggleTagMatch => {
            state.org.tag_match_all = !state.org.tag_match_all;
            state.offset = 0;
            refresh_list_and_details(service, state);
            state.set_status(
                if state.org.tag_match_all {
                    "Tag filter matches ALL tags."
                } else {
                    "Tag filter matches ANY tag."
                },
                false,
            );
        }
        TuiAction::MergeTags => {
            let rows = tag_picker_rows(state);
            if rows.len() < 2 {
                state.set_status("Merging requires at least two tags.".to_owned(), true);
                return;
            }
            open_list_picker(
                state,
                "Merge FROM which tag?".to_owned(),
                rows,
                PickerPurpose::MergeTagSource,
            );
        }
        TuiAction::CreateNote => open_text_dialog(
            state,
            "New secure note title".to_owned(),
            false,
            MAX_NAME_CHARS,
            TextAction::NoteTitle,
        ),
        TuiAction::CreateAttachedNote => {
            if state.selected_summary().is_some() {
                "attached".clone_into(&mut state.org.pending);
                open_text_dialog(
                    state,
                    "New attached note title".to_owned(),
                    false,
                    MAX_NAME_CHARS,
                    TextAction::NoteTitle,
                );
            }
        }
        TuiAction::EditNote => {
            let Some(note) = state.org.selected_note() else {
                return;
            };
            if note.sensitivity == "sensitive" {
                open_confirm(
                    state,
                    "Edit sensitive note",
                    vec![
                        format!("Note '{}' is marked sensitive.", note.title),
                        "Its plaintext content will be loaded into the editor and visible on this screen.".to_owned(),
                    ],
                    ConfirmAction::EditNoteContent,
                );
            } else {
                open_note_editor_for_existing(org, state);
            }
        }
        TuiAction::RenameNote => {
            if state.org.selected_note().is_some() {
                open_text_dialog(
                    state,
                    "New note title".to_owned(),
                    false,
                    MAX_NAME_CHARS,
                    TextAction::RenameNote,
                );
            }
        }
        TuiAction::RevealNote => {
            let Some(note) = state.org.selected_note() else {
                return;
            };
            if note.sensitivity == "sensitive" {
                open_confirm(
                    state,
                    "Reveal note content",
                    vec![
                        format!("Note '{}' is marked sensitive.", note.title),
                        "The plaintext will be visible on this screen.".to_owned(),
                        "Make sure nobody else can see your terminal.".to_owned(),
                    ],
                    ConfirmAction::RevealNote,
                );
            } else {
                reveal_note(org, state);
            }
        }
        TuiAction::CopyNote => {
            if let Some(note) = state.org.selected_note() {
                open_confirm(
                    state,
                    "Copy note to clipboard",
                    vec![
                        format!(
                            "Note '{}' content will be copied to the OS clipboard.",
                            note.title
                        ),
                        format!("Clipboard auto-clears after {CLIPBOARD_CLEAR_SECONDS}s."),
                    ],
                    ConfirmAction::CopyNote,
                );
            }
        }
        TuiAction::ToggleNotePin => {
            if let Some(note) = state.org.selected_note().cloned() {
                let reference = note_reference(&note);
                match org.notes.pin(None, &reference, !note.pinned) {
                    Ok(_) => {
                        refresh_notes(org, state);
                        state.set_status(
                            if note.pinned {
                                "Note unpinned."
                            } else {
                                "Note pinned."
                            },
                            false,
                        );
                    }
                    Err(error) => state.set_status(error.to_string(), true),
                }
            }
        }
        TuiAction::RemoveNote => {
            if let Some(note) = state.org.selected_note() {
                open_confirm(
                    state,
                    "Remove secure note",
                    vec![
                        format!("Archive note '{}'?", note.title),
                        "The note is archived and no longer listed.".to_owned(),
                    ],
                    ConfirmAction::RemoveNote,
                );
            }
        }
        TuiAction::AssignNoteFolder => {
            if state.org.selected_note().is_some() {
                let mut rows = vec![(String::new(), "<vault root>".to_owned())];
                for candidate in &state.org.tree_rows {
                    rows.push((candidate.id.clone(), candidate.path.clone()));
                }
                open_list_picker(
                    state,
                    "Assign note to folder".to_owned(),
                    rows,
                    PickerPurpose::NoteFolder,
                );
            }
        }
        TuiAction::EditNoteTags => {
            if state.org.selected_note().is_some() {
                open_text_dialog(
                    state,
                    "Note tags (comma-separated)".to_owned(),
                    false,
                    MAX_DESCRIPTION_CHARS,
                    TextAction::EditNoteTags,
                );
            }
        }
        TuiAction::ViewCredentialNotes => {
            if let Some(summary) = state.selected_summary() {
                state.org.note_credential_filter =
                    Some((summary.id.as_str().to_owned(), summary.name.clone()));
                state.org.view = View::Notes;
                state.org.pane = Pane::List;
                state.mode = Mode::Normal;
                refresh_notes(org, state);
            }
        }
        TuiAction::ClearNoteFilter => {
            state.org.note_credential_filter = None;
            refresh_notes(org, state);
            state.set_status("Showing all notes.".to_owned(), false);
        }
    }
}

/// Credentials targeted by bulk operations: marks when present, else the
/// selected row.
fn move_targets(state: &AppState) -> Vec<(String, Option<u64>)> {
    if !state.org.marks.is_empty() {
        // Revision checking is skipped for marked rows because their details
        // are not loaded; the engine treats None as unchecked.
        return state
            .org
            .marks
            .iter()
            .map(|id| (id.clone(), None))
            .collect();
    }
    state
        .selected_summary()
        .map(|summary| (summary.id.as_str().to_owned(), None))
        .into_iter()
        .collect()
}

/// Executes an atomic credential move through the shared folder service.
fn move_credentials(org: &OrgServices, state: &mut AppState, target: Option<&str>) {
    let targets = move_targets(state);
    if targets.is_empty() {
        state.set_status("No credentials selected or marked.".to_owned(), true);
        return;
    }
    let count = targets.len();
    let request = MoveCredentialsRequest {
        vault_id: None,
        references: targets
            .iter()
            .map(|(id, _)| CredentialReference::Id(id.clone()))
            .collect(),
        expected_revisions: targets.iter().map(|(_, revision)| *revision).collect(),
        target_folder: target.map(str::to_owned),
    };
    match org.folders.move_credentials(request) {
        Ok(_) => {
            state.org.marks.clear();
            state.details = None;
            refresh_org(org, state);
            state.set_status(format!("Moved {count} credential(s)."), false);
            // The credential list itself is refreshed by the caller chain.
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
}

/// Tag picker rows with usage information in the label.
fn tag_picker_rows(state: &AppState) -> Vec<(String, String)> {
    state
        .org
        .tags
        .iter()
        .map(|tag| {
            (
                tag.name.clone(),
                format!(
                    "{} ({} credentials, {} notes)",
                    tag.name, tag.usage_count, tag.note_usage_count
                ),
            )
        })
        .collect()
}

/// Opens the generic list-picker dialog.
fn open_list_picker(
    state: &mut AppState,
    title: String,
    rows: Vec<(String, String)>,
    purpose: PickerPurpose,
) {
    state.dialog = Some(Dialog::ListPicker(ListPicker {
        title,
        rows,
        index: 0,
        purpose,
        return_mode: state.mode,
    }));
    state.mode = Mode::ConfirmDialog;
}

/// Builds the note reference for engine calls.
fn note_reference(note: &crate::modules::note::NoteMetadata) -> NoteReference {
    NoteReference {
        reference: note.id.clone(),
        credential: None,
    }
}

/// Reveals the selected note into the reveal overlay.
fn reveal_note(org: &OrgServices, state: &mut AppState) {
    let Some(note) = state.org.selected_note() else {
        return;
    };
    let reference = note_reference(note);
    match org
        .notes
        .reveal_content(None, &reference, note.sensitivity == "sensitive")
    {
        Ok(content) => {
            state.reveal = Some(RevealState {
                title: format!("Note: {}", note.title),
                body: content,
                return_to: state.mode,
                scroll: 0,
                visible: std::cell::Cell::new(0),
            });
            state.mode = Mode::RevealView;
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
}

/// Loads the selected note's content into the multiline editor for updating.
/// The format is parsed before the content is revealed; an unknown stored
/// format fails closed without disclosing plaintext into the editor.
fn open_note_editor_for_existing(org: &OrgServices, state: &mut AppState) {
    let Some(note) = state.org.selected_note().cloned() else {
        return;
    };
    let format = match NoteFormat::parse(&note.format) {
        Ok(format) => format,
        Err(error) => {
            state.set_status(error.to_string(), true);
            return;
        }
    };
    let reference = note_reference(&note);
    match org
        .notes
        .reveal_content(None, &reference, note.sensitivity == "sensitive")
    {
        Ok(content) => {
            state.dialog = Some(Dialog::NoteEditor(Box::new(NoteEditor::for_edit(
                format!("Edit note: {}", note.title),
                note.title.clone(),
                note.id.clone(),
                note.revision,
                content.expose_secret().to_owned(),
                format,
                state.mode,
            ))));
            state.mode = Mode::ConfirmDialog;
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
}

/// Direction of a page transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PageStep {
    Next,
    Prev,
}

/// Computes the target offset for a page step from the currently known total.
fn page_target(state: &AppState, step: PageStep) -> Option<usize> {
    match step {
        PageStep::Next => next_page_offset(state.offset, state.total, PAGE_SIZE),
        PageStep::Prev => prev_page_offset(state.offset, PAGE_SIZE),
    }
}

/// Moves the list viewport one page in the requested direction, resets the
/// selection to the top of the new page, and reloads list plus details so the
/// panes stay coherent. When no step is possible against the locally known
/// total, the authoritative total is re-read exactly once before concluding:
/// external growth can create a further page the stale total hides. This is
/// bounded — the re-read happens only at the apparent boundary and never
/// repeats within one keypress.
fn change_page(service: &CredentialService, state: &mut AppState, step: PageStep) {
    let mut target = page_target(state, step);
    if target.is_none() {
        refresh_list(service, state);
        target = page_target(state, step);
    }
    let Some(offset) = target else {
        state.set_status(
            match step {
                PageStep::Next => "Already on the last page.",
                PageStep::Prev => "Already on the first page.",
            },
            false,
        );
        return;
    };
    state.offset = offset;
    state.selected = 0;
    state.details = None;
    refresh_list_and_details(service, state);
    state.set_status(
        format!(
            "Page {} of {}.",
            state.offset / PAGE_SIZE + 1,
            state.total.div_ceil(PAGE_SIZE).max(1)
        ),
        false,
    );
}

fn start_create(service: &CredentialService, state: &mut AppState) {
    let templates = service.list_templates();
    if templates.is_empty() {
        state.set_status("No templates available.", true);
    } else {
        state.create = Some(CreateFlow::PickTemplate {
            index: 0,
            templates,
        });
        state.mode = Mode::Create;
    }
}

/// Opens the rename dialog for the selected credential. The authoritative
/// duplicate/uniqueness checks run inside `rename_credential` at submit time
/// with the expected revision; nothing is validated here beyond input bounds.
fn start_rename(state: &mut AppState) {
    let Some(summary) = state.selected_summary() else {
        return;
    };
    let name = summary.name.clone();
    if state.details.is_none() {
        state.set_status(
            "Credential details are unavailable; refresh before renaming.",
            true,
        );
        return;
    }
    open_text_dialog(
        state,
        format!("Rename credential '{name}'"),
        false,
        MAX_NAME_CHARS,
        TextAction::RenameCredential,
    );
}

/// Opens the description dialog for the selected credential, prefilled with
/// the current redacted-safe description metadata. Descriptions are non-secret
/// metadata already rendered in the details pane.
fn start_edit_description(state: &mut AppState) {
    let Some(summary) = state.selected_summary() else {
        return;
    };
    let name = summary.name.clone();
    let Some(details) = &state.details else {
        state.set_status(
            "Credential details are unavailable; refresh before editing.",
            true,
        );
        return;
    };
    let existing = details.description.clone().unwrap_or_default();
    open_text_dialog(
        state,
        format!("Description for '{name}' (empty clears)"),
        false,
        MAX_DESCRIPTION_CHARS,
        TextAction::EditDescription,
    );
    if let Some(Dialog::Text(dialog)) = &mut state.dialog {
        *dialog.buffer = existing;
    }
}

fn start_duplicate(state: &mut AppState) {
    if let Some(summary) = state.selected_summary() {
        open_confirm(
            state,
            "Duplicate credential",
            vec![
                format!("Credential '{}' will be duplicated.", summary.name),
                "All stored field values, including sensitive values, will be copied.".to_owned(),
                "You will choose a new unique name before anything is written.".to_owned(),
            ],
            ConfirmAction::DuplicateCredential,
        );
    }
}

fn start_remove(state: &mut AppState) {
    if let Some(summary) = state.selected_summary() {
        open_text_dialog(
            state,
            format!("Type the name '{}' to confirm removal", summary.name),
            false,
            MAX_NAME_CHARS,
            TextAction::RemoveConfirmation,
        );
    }
}

fn start_add_field(state: &mut AppState) {
    open_text_dialog(
        state,
        "New field key (lowercase, digits, . _ -)",
        false,
        128,
        TextAction::AddFieldKey,
    );
}

fn start_edit_field_value(state: &mut AppState) {
    if let Some(field) = state.selected_field() {
        open_text_dialog(
            state,
            format!("New value for '{}'", field.label),
            field.sensitive,
            MAX_VALUE_CHARS,
            TextAction::EditFieldValue,
        );
    }
}

fn start_clear_field_value(state: &mut AppState) {
    if let Some(field) = state.selected_field() {
        open_confirm(
            state,
            "Clear field value",
            vec![
                format!("The stored value for '{}' will be cleared.", field.label),
                "Required fields cannot be cleared. This does not erase historical ciphertext."
                    .to_owned(),
            ],
            ConfirmAction::ClearFieldValue,
        );
    }
}

/// Opens the relabel dialog for a custom field, or surfaces the typed
/// unsupported status for template-owned fields. Template labels belong to
/// the shared immutable template schema; `update_custom_field_label` enforces
/// this authoritatively at submit time and returns its typed unsupported
/// error, which is rendered in the status line. The convenience pre-check
/// here exists only so the operator is not asked to type a label that can
/// never apply. Stable keys and field ids are never editable.
fn start_relabel_field(state: &mut AppState) {
    let Some(field) = state.selected_field() else {
        return;
    };
    if !relabel_supported(field) {
        state.set_status(
            format!(
                "Cannot relabel '{}': template field labels belong to the shared template schema; only custom fields can be relabeled.",
                field.key.as_str()
            ),
            true,
        );
        return;
    }
    open_text_dialog(
        state,
        format!("New label for custom field '{}'", field.key.as_str()),
        false,
        MAX_NAME_CHARS,
        TextAction::RelabelField,
    );
}

/// Reveal entry point shared by the details keybinding, the reveal overlay,
/// and the command palette. Sensitive fields always pass through the explicit
/// risk confirmation before the authorized reveal runs.
fn reveal_action(service: &CredentialService, state: &mut AppState) {
    let Some(field) = state.selected_field() else {
        return;
    };
    let key_name = field.key.as_str().to_owned();
    if field.sensitive {
        open_confirm(
            state,
            "Reveal field value",
            vec![
                format!("Field '{key_name}' is marked sensitive."),
                "The plaintext value will be visible on this screen.".to_owned(),
                "Make sure nobody else can see your terminal.".to_owned(),
            ],
            ConfirmAction::RevealField,
        );
    } else {
        reveal_field(service, state, &key_name);
    }
}

/// Copy entry point shared by the details keybinding, the reveal overlay, and
/// the command palette. Clipboard exposure is an independently authorized
/// action: a sensitive or confirm-policy field is confirmed explicitly even
/// when its plaintext is already on screen.
fn copy_action(service: &CredentialService, state: &mut AppState) {
    let Some(field) = state.selected_field() else {
        return;
    };
    let key_name = field.key.as_str().to_owned();
    let needs_confirm = field.sensitive
        || field.copy_policy == crate::modules::credential::domain::CopyPolicy::Confirm;
    if needs_confirm {
        open_confirm(
            state,
            "Copy field to clipboard",
            vec![
                format!("Field '{key_name}' will be copied to the OS clipboard."),
                "The plaintext is never shown on screen.".to_owned(),
                format!("Clipboard auto-clears after {CLIPBOARD_CLEAR_SECONDS}s."),
            ],
            ConfirmAction::CopyField,
        );
    } else {
        copy_field(service, state, &key_name);
    }
}

/// Opens the command palette over the current mode. The palette is a filtered
/// list overlay: rows are static trusted labels, the filter input is bounded
/// and control-free, and invoking a row dispatches its `TuiAction` through
/// exactly the same path as the keybinding.
pub(crate) fn open_palette(state: &mut AppState) {
    state.palette = Some(PaletteState {
        query: String::new(),
        index: 0,
        return_mode: state.mode,
    });
    state.mode = Mode::Palette;
}

fn is_key_flow_text_action(action: TextAction) -> bool {
    matches!(
        action,
        TextAction::KeyFlowDestinationPath
            | TextAction::KeyFlowCurrentPassphrase
            | TextAction::KeyFlowNewPassphrase
            | TextAction::KeyFlowConfirmPassphrase
    )
}

fn is_key_flow_confirm_action(action: ConfirmAction) -> bool {
    matches!(
        action,
        ConfirmAction::ConfirmKeyPassphraseChange
            | ConfirmAction::ConfirmKeyCopy
            | ConfirmAction::ConfirmKeyShare
    )
}

/// Prompt metadata for one key-flow input step. Secret prompts are always
/// masked; only the destination path is plain operational metadata.
fn key_flow_prompt(kind: KeyFlowKind, step: KeyFlowStep) -> (String, bool, usize, TextAction) {
    match step {
        KeyFlowStep::DestinationPath => (
            "Protected destination key-file path".to_owned(),
            false,
            MAX_KEY_PATH_CHARS,
            TextAction::KeyFlowDestinationPath,
        ),
        KeyFlowStep::CurrentPassphrase => {
            let title = match kind {
                KeyFlowKind::VerifyKeyFile | KeyFlowKind::VerifyIntegrity => {
                    "Key-file passphrase".to_owned()
                }
                KeyFlowKind::ChangePassphrase => "Current key-file passphrase".to_owned(),
                KeyFlowKind::CopyProtectedKey | KeyFlowKind::CreateShareKey => {
                    "Current owner key passphrase".to_owned()
                }
            };
            (
                title,
                true,
                MAX_VALUE_CHARS,
                TextAction::KeyFlowCurrentPassphrase,
            )
        }
        KeyFlowStep::NewPassphrase => {
            let title = match kind {
                KeyFlowKind::ChangePassphrase => "New key-file passphrase".to_owned(),
                KeyFlowKind::CopyProtectedKey => "Destination key-file passphrase".to_owned(),
                KeyFlowKind::CreateShareKey => "Share-key passphrase".to_owned(),
                KeyFlowKind::VerifyKeyFile | KeyFlowKind::VerifyIntegrity => {
                    "Key-file passphrase".to_owned()
                }
            };
            (
                title,
                true,
                MAX_VALUE_CHARS,
                TextAction::KeyFlowNewPassphrase,
            )
        }
        KeyFlowStep::ConfirmPassphrase => {
            let title = match kind {
                KeyFlowKind::ChangePassphrase => "Confirm new key-file passphrase".to_owned(),
                KeyFlowKind::CopyProtectedKey => "Confirm destination passphrase".to_owned(),
                KeyFlowKind::CreateShareKey => "Confirm share-key passphrase".to_owned(),
                KeyFlowKind::VerifyKeyFile | KeyFlowKind::VerifyIntegrity => {
                    "Key-file passphrase".to_owned()
                }
            };
            (
                title,
                true,
                MAX_VALUE_CHARS,
                TextAction::KeyFlowConfirmPassphrase,
            )
        }
    }
}

/// Opens the dialog for the flow's current step. The flow itself remains in
/// `state.security.flow`; only the active buffer is held by `TextDialog`.
fn open_key_flow_dialog(state: &mut AppState) {
    let Some(flow) = state.security.flow.as_ref() else {
        return;
    };
    let (Some(kind), Some(step)) = (flow.kind, flow.step) else {
        state.security.flow = None;
        state.set_status("Key operation state is incomplete; start again.", true);
        return;
    };
    let (title, masked, bound, action) = key_flow_prompt(kind, step);
    open_text_dialog(state, title, masked, bound, action);
}

fn start_key_flow(state: &mut AppState, kind: KeyFlowKind, step: KeyFlowStep) {
    state.security.flow = Some(KeyFlow::new(kind, step));
    open_key_flow_dialog(state);
}

/// Moves a completed text step to the next prompt, executes a verify-only
/// flow, or opens the explicit final confirmation for mutating flows.
fn advance_key_flow(org: &OrgServices, state: &mut AppState, mut flow: KeyFlow) {
    let (Some(kind), Some(step)) = (flow.kind, flow.step) else {
        state.set_status("Key operation state is incomplete; start again.", true);
        return;
    };
    let Some(next) = step.next(kind) else {
        state.security.flow = Some(flow);
        finish_key_flow_input(org, state);
        return;
    };
    flow.step = Some(next);
    state.security.flow = Some(flow);
    open_key_flow_dialog(state);
}

/// Converts the zeroizing dialog buffer into the service's secret type without
/// rendering or formatting the value.
fn secret_from_zeroizing(mut value: zeroize::Zeroizing<String>) -> SecretString {
    SecretString::new(std::mem::take(&mut *value))
}

/// Handles one submitted key-flow text step. The action must match the flow's
/// current step so a stale dialog cannot write into the wrong secret slot.
fn submit_key_flow_text(
    org: &OrgServices,
    state: &mut AppState,
    action: TextAction,
    buffer: zeroize::Zeroizing<String>,
) {
    let Some(mut flow) = state.security.flow.take() else {
        state.set_status("Key operation input expired; start again.", true);
        return;
    };
    let (Some(kind), Some(step)) = (flow.kind, flow.step) else {
        state.set_status("Key operation state is incomplete; start again.", true);
        return;
    };
    let expected = key_flow_prompt(kind, step).3;
    if action != expected {
        state.set_status("Key operation input did not match its pending step.", true);
        return;
    }
    match step {
        KeyFlowStep::DestinationPath => {
            flow.destination.clear();
            flow.destination.push_str(buffer.as_str());
        }
        KeyFlowStep::CurrentPassphrase => flow.secrets.current = Some(buffer),
        KeyFlowStep::NewPassphrase => flow.secrets.new_value = Some(buffer),
        KeyFlowStep::ConfirmPassphrase => {
            flow.secrets.new_value_confirmation = Some(buffer);
        }
    }
    advance_key_flow(org, state, flow);
}

/// Opens the final explicit confirmation for mutating key workflows or runs a
/// verify-only workflow immediately after its masked passphrase is collected.
fn finish_key_flow_input(org: &OrgServices, state: &mut AppState) {
    let Some(flow) = state.security.flow.take() else {
        state.set_status("Key operation input expired; start again.", true);
        return;
    };
    let Some(kind) = flow.kind else {
        state.set_status("Key operation state is incomplete; start again.", true);
        return;
    };
    match kind {
        KeyFlowKind::VerifyKeyFile | KeyFlowKind::VerifyIntegrity => {
            execute_key_flow(org, state, flow);
        }
        KeyFlowKind::ChangePassphrase => {
            state.security.flow = Some(flow);
            open_confirm(
                state,
                "Change key passphrase",
                vec![
                    "This rewraps the protected key file with a new passphrase.".to_owned(),
                    "It does NOT rotate the portable key, database root key, vault root keys, or previously copied key files.".to_owned(),
                    "Enter confirms the change; Esc cancels.".to_owned(),
                ],
                ConfirmAction::ConfirmKeyPassphraseChange,
            );
        }
        KeyFlowKind::CopyProtectedKey => {
            state.security.flow = Some(flow);
            let destination = state
                .security
                .flow
                .as_ref()
                .map_or_else(String::new, |flow| flow.destination.clone());
            open_confirm(
                state,
                "Copy protected key",
                vec![
                    format!("Destination: {destination}"),
                    "The copy has the SAME whole-database authority; it is not a separately revocable identity.".to_owned(),
                    "The TUI fails closed if the destination already exists; choose a new protected path.".to_owned(),
                    "Enter confirms creation; Esc cancels.".to_owned(),
                ],
                ConfirmAction::ConfirmKeyCopy,
            );
        }
        KeyFlowKind::CreateShareKey => {
            state.security.flow = Some(flow);
            let destination = state
                .security
                .flow
                .as_ref()
                .map_or_else(String::new, |flow| flow.destination.clone());
            open_confirm(
                state,
                "Create whole-database share key",
                vec![
                    format!("Destination: {destination}"),
                    "This grants access to the ENTIRE encrypted database snapshot through one-time bootstrap material.".to_owned(),
                    "It is not per-vault sharing, fine-grained access, or independently revocable once copied.".to_owned(),
                    "The destination must not already exist. Enter confirms creation; Esc cancels.".to_owned(),
                ],
                ConfirmAction::ConfirmKeyShare,
            );
        }
    }
}

/// Executes the collected key workflow through the shared typed services.
/// Secrets are converted only at this service boundary and dropped with the
/// flow; no key material is rendered or persisted by the TUI.
#[allow(clippy::too_many_lines)] // Flat per-workflow service-call arms.
fn execute_key_flow(org: &OrgServices, state: &mut AppState, flow: KeyFlow) {
    let Some(kind) = flow.kind else {
        state.set_status("Key operation state is incomplete; start again.", true);
        return;
    };
    let mut secrets = flow.secrets;
    let current = secrets.current.take().map(secret_from_zeroizing);
    let new_value = secrets.new_value.take().map(secret_from_zeroizing);
    let confirmation = secrets
        .new_value_confirmation
        .take()
        .map(secret_from_zeroizing);
    let request = org.key_context.request();
    match kind {
        KeyFlowKind::VerifyKeyFile => {
            let Some(passphrase) = current else {
                state.set_status("Key verification input is incomplete.", true);
                return;
            };
            match org.keys.verify(&request, &passphrase) {
                Ok(verification) => {
                    state.security.key_verification = Some(verification);
                    state.set_status("Protected key file verified.", false);
                    load_security_inspection(org, state);
                }
                Err(error) => state.set_status(format!("Key verification failed: {error}"), true),
            }
        }
        KeyFlowKind::VerifyIntegrity => {
            let Some(passphrase) = current else {
                state.set_status("Security verification input is incomplete.", true);
                return;
            };
            match org.security.verify_integrity(&request, &passphrase) {
                Ok(verification) => {
                    state.security.integrity_verification = Some(verification);
                    state.set_status("Security and database integrity verified.", false);
                    load_security_inspection(org, state);
                }
                Err(error) => {
                    state.set_status(format!("Security verification failed: {error}"), true);
                }
            }
        }
        KeyFlowKind::ChangePassphrase => {
            let (Some(current), Some(new), Some(confirmation)) = (current, new_value, confirmation)
            else {
                state.set_status("Passphrase change input is incomplete.", true);
                return;
            };
            let result = org
                .keys
                .change_passphrase(&request, &current, &new, &confirmation);
            let receipt = match result {
                Ok(receipt) => {
                    state.set_status(
                        "Passphrase protection changed; key material was not rotated.",
                        false,
                    );
                    Some(receipt)
                }
                Err(error) => {
                    state.set_status(format!("Passphrase change failed: {error}"), true);
                    None
                }
            };
            refresh_security(org, state);
            state.security.operation_receipt = receipt;
        }
        KeyFlowKind::CopyProtectedKey => {
            let (Some(current), Some(new), Some(confirmation)) = (current, new_value, confirmation)
            else {
                state.set_status("Protected-copy input is incomplete.", true);
                return;
            };
            if flow.destination.trim().is_empty() {
                state.set_status("Protected-copy destination is empty.", true);
                return;
            }
            let result = org.keys.copy_protected_key(
                &request,
                &current,
                flow.destination.as_str(),
                &new,
                &confirmation,
                false,
            );
            let receipt = match result {
                Ok(receipt) => {
                    state.set_status(
                        format!("Protected key copy verified at {}.", receipt.key_file),
                        false,
                    );
                    Some(receipt)
                }
                Err(error) => {
                    state.set_status(format!("Protected key copy failed: {error}"), true);
                    None
                }
            };
            refresh_security(org, state);
            state.security.operation_receipt = receipt;
        }
        KeyFlowKind::CreateShareKey => {
            let (Some(current), Some(new), Some(confirmation)) = (current, new_value, confirmation)
            else {
                state.set_status("Share-key input is incomplete.", true);
                return;
            };
            if flow.destination.trim().is_empty() {
                state.set_status("Share-key destination is empty.", true);
                return;
            }
            let result = org.keys.create_share_key(
                &request,
                &current,
                flow.destination.as_str(),
                &new,
                &confirmation,
            );
            let receipt = match result {
                Ok(receipt) => {
                    state.set_status(
                        format!("Whole-database share key verified at {}.", receipt.key_file),
                        false,
                    );
                    Some(receipt)
                }
                Err(error) => {
                    state.set_status(format!("Share-key creation failed: {error}"), true);
                    None
                }
            };
            refresh_security(org, state);
            state.security.operation_receipt = receipt;
        }
    }
}

/// Confirms that a key-flow confirmation dialog matches the pending operation
/// before executing it. This prevents a generic Enter on a mismatched dialog
/// from invoking the wrong service method.
fn confirm_key_flow(org: &OrgServices, state: &mut AppState, action: ConfirmAction) {
    let expected = match action {
        ConfirmAction::ConfirmKeyPassphraseChange => Some(KeyFlowKind::ChangePassphrase),
        ConfirmAction::ConfirmKeyCopy => Some(KeyFlowKind::CopyProtectedKey),
        ConfirmAction::ConfirmKeyShare => Some(KeyFlowKind::CreateShareKey),
        _ => None,
    };
    let Some(flow) = state.security.flow.take() else {
        state.set_status("Key operation input expired; start again.", true);
        return;
    };
    if flow.kind != expected {
        state.set_status(
            "Confirmation did not match the pending key operation.",
            true,
        );
        return;
    }
    execute_key_flow(org, state, flow);
}

/// Number of palette rows visible for a filter query in the current state.
fn filtered_palette_len(state: &AppState, query: &str) -> usize {
    filter_palette(&palette_entries(state), query).len()
}

/// Resolves the highlighted palette row to its action and restores the
/// originating interaction mode so the follow-up dispatch — including any
/// dialog it opens — behaves exactly as if the keybinding had been pressed
/// in that mode. Returns `None` when the filter matches no row; the caller
/// keeps the palette open in that case. This seam is service-free so the
/// mode-restoration invariant is directly unit-testable.
fn resolve_palette_enter(state: &mut AppState, palette: &PaletteState) -> Option<TuiAction> {
    // The caller owns the palette state while dispatching. Temporarily expose
    // the palette's origin as the effective mode so availability filtering is
    // identical to the mode from which the palette was opened.
    let modal_mode = std::mem::replace(&mut state.mode, palette.return_mode);
    let entries = palette_entries(state);
    state.mode = modal_mode;
    let filtered = filter_palette(&entries, &palette.query);
    let action = filtered.get(palette.index)?.action;
    state.mode = palette.return_mode;
    Some(action)
}

fn handle_palette_key(
    service: &CredentialService,
    org: &OrgServices,
    state: &mut AppState,
    key: KeyEvent,
) {
    let Some(mut palette) = state.palette.take() else {
        state.mode = Mode::Normal;
        return;
    };
    match key.code {
        KeyCode::Esc => {
            // The palette state is dropped here; only the mode is restored.
            state.mode = palette.return_mode;
        }
        KeyCode::Enter => {
            match resolve_palette_enter(state, &palette) {
                // The resolution restores the originating mode first, so
                // follow-up dialogs capture the correct return mode; dispatch
                // then runs exactly the same action path as the keybinding.
                Some(action) => dispatch(service, org, state, action),
                // No matching row: keep the palette open rather than acting.
                None => state.palette = Some(palette),
            }
        }
        KeyCode::Up => {
            palette.index = palette.index.saturating_sub(1);
            state.palette = Some(palette);
        }
        KeyCode::Down => {
            if palette.index + 1 < filtered_palette_len(state, &palette.query) {
                palette.index += 1;
            }
            state.palette = Some(palette);
        }
        KeyCode::Backspace => {
            palette.query.pop();
            palette.index = 0;
            state.palette = Some(palette);
        }
        KeyCode::Char(_) => {
            // Control/alt/super-modified input is a terminal or command
            // shortcut, never literal filter text — the same input rule the
            // other text dialogs enforce.
            if text_input_char(&mut palette.query, key, MAX_PALETTE_QUERY_CHARS) {
                palette.index = 0;
            }
            state.palette = Some(palette);
        }
        _ => state.palette = Some(palette),
    }
}

fn handle_search_key(service: &CredentialService, state: &mut AppState, key: KeyEvent) {
    match key.code {
        KeyCode::Esc => {
            state.query.clear();
            state.offset = 0;
            state.search_pending = None;
            state.mode = Mode::Normal;
            refresh_list_and_details(service, state);
        }
        KeyCode::Enter => {
            state.search_pending = None;
            state.mode = Mode::Normal;
            refresh_list_and_details(service, state);
        }
        // Every search-text change restarts at the first page so the operator
        // is never stranded on a deep offset of a narrowing result set. The
        // refresh itself is debounced by the event loop so typing does not
        // perform one full vault read per character.
        KeyCode::Backspace => {
            state.query.pop();
            state.offset = 0;
            state.search_pending = Some(Instant::now());
        }
        KeyCode::Char(_) if text_input_char(&mut state.query, key, MAX_NAME_CHARS) => {
            state.offset = 0;
            state.search_pending = Some(Instant::now());
        }
        _ => {}
    }
}

/// Handles keys for the field-type picker step of the add-custom-field
/// chain. This step never touches the service: navigation only reorders the
/// picker, cancellation restores the originating mode, and acceptance opens
/// the chained value dialog. Keeping it service-free keeps the chain's
/// mode-restoration invariant directly testable.
fn handle_type_picker_key(state: &mut AppState, mut picker: TypePicker, key: KeyEvent) {
    match key.code {
        KeyCode::Esc => state.mode = picker.return_mode,
        KeyCode::Char('j') | KeyCode::Down => {
            picker.index = (picker.index + 1).min(CredentialFieldType::ALL.len() - 1);
            state.dialog = Some(Dialog::TypePicker(picker));
        }
        KeyCode::Char('k') | KeyCode::Up => {
            picker.index = picker.index.saturating_sub(1);
            state.dialog = Some(Dialog::TypePicker(picker));
        }
        KeyCode::Enter => {
            state.add_field.field_type = CredentialFieldType::ALL[picker.index];
            state.add_field.sensitive =
                CredentialFieldType::ALL[picker.index].inherently_sensitive();
            // Restore the originating mode first so the chained value dialog
            // captures it as its own return mode; otherwise the whole chain
            // would end in the fallback normal mode.
            state.mode = picker.return_mode;
            open_text_dialog(
                state,
                "Initial value (optional; Enter submits, empty = missing)",
                state.add_field.sensitive,
                MAX_VALUE_CHARS,
                TextAction::AddFieldValue,
            );
        }
        _ => state.dialog = Some(Dialog::TypePicker(picker)),
    }
}

/// Outcome of one key press inside the note editor overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoteEditorAction {
    /// Keep editing; the dialog stays open.
    Continue,
    /// Persist through the shared note service.
    Save,
    /// Close the editor; the buffer drops (and zeroizes) with the dialog.
    Close,
}

/// Note-editor key mapping.
///
/// - Ctrl+S / Ctrl+Enter: save. Crossterm cannot distinguish Ctrl+Enter from
///   plain Enter on most terminals because the carriage-return byte is
///   identical; where the terminal does report it, both bindings save.
/// - Ctrl+Z / Ctrl+Y: undo/redo (bounded, coalesced per typing run).
/// - Ctrl+T: toggle Plain/Markdown format. Ctrl+P: toggle Markdown preview.
/// - Shift+arrows/Home/End extend the selection where crossterm reports the
///   SHIFT modifier (reliable on mainstream terminals; some terminal emulator
///   and multiplexer combinations swallow or rebind shift-modified keys — the
///   editor still works fully without selection in that case).
/// - Ctrl/Alt+Left/Right move by Unicode word boundaries; Ctrl+Home/End move
///   to document start/end.
/// - Esc on a dirty editor arms a visible discard warning; a second Esc
///   discards. Any other key disarms the warning so a stale armed state can
///   never cause an accidental loss later.
fn move_vertical_up(editor: &mut NoteTextEditor, shift: bool) {
    editor.move_vertical(false, shift);
}

fn move_vertical_down(editor: &mut NoteTextEditor, shift: bool) {
    editor.move_vertical(true, shift);
}

fn note_editor_key(
    editor: &mut NoteEditor,
    key: KeyEvent,
    state: &mut AppState,
) -> NoteEditorAction {
    let control = key.modifiers.contains(event::KeyModifiers::CONTROL);
    let shift = key.modifiers.contains(event::KeyModifiers::SHIFT);
    let alt = key.modifiers.contains(event::KeyModifiers::ALT);

    // Save is honored even while the discard warning is armed.
    if control && (matches!(key.code, KeyCode::Char('s')) || matches!(key.code, KeyCode::Enter)) {
        return NoteEditorAction::Save;
    }

    if let KeyCode::Esc = key.code {
        if editor.has_unsaved_changes() && !editor.discard_armed() {
            editor.arm_discard();
            return NoteEditorAction::Continue;
        }
        return NoteEditorAction::Close;
    }

    // Every non-Esc key continues working and therefore disarms the warning.
    editor.clear_discard_armed();

    if control && matches!(key.code, KeyCode::Char('t')) {
        editor.toggle_format();
        return NoteEditorAction::Continue;
    }
    if control && matches!(key.code, KeyCode::Char('p')) {
        editor.toggle_preview();
        return NoteEditorAction::Continue;
    }

    if editor.is_preview() {
        match key.code {
            KeyCode::Up => editor.scroll_preview(-1),
            KeyCode::Down => editor.scroll_preview(1),
            KeyCode::PageUp => editor.scroll_preview(-10),
            KeyCode::PageDown => editor.scroll_preview(10),
            KeyCode::Home if control => editor.scroll_preview(isize::MIN + 1),
            _ => {}
        }
        return NoteEditorAction::Continue;
    }

    if control && matches!(key.code, KeyCode::Char('z')) {
        editor.editor.undo();
        return NoteEditorAction::Continue;
    }
    if control && matches!(key.code, KeyCode::Char('y')) {
        editor.editor.redo();
        return NoteEditorAction::Continue;
    }

    // Movement keys mutate cursor/selection only.
    let movement: Option<fn(&mut NoteTextEditor, bool)> = match key.code {
        KeyCode::Left if control || alt => Some(NoteTextEditor::move_word_left),
        KeyCode::Right if control || alt => Some(NoteTextEditor::move_word_right),
        KeyCode::Left => Some(NoteTextEditor::move_left),
        KeyCode::Right => Some(NoteTextEditor::move_right),
        KeyCode::Up => Some(move_vertical_up),
        KeyCode::Down => Some(move_vertical_down),
        KeyCode::Home if control => Some(NoteTextEditor::move_document_start),
        KeyCode::End if control => Some(NoteTextEditor::move_document_end),
        KeyCode::Home => Some(NoteTextEditor::move_home),
        KeyCode::End => Some(NoteTextEditor::move_end),
        _ => None,
    };
    if let Some(apply) = movement {
        apply(&mut editor.editor, shift);
        return NoteEditorAction::Continue;
    }

    let result = match key.code {
        KeyCode::Enter if !control && !alt => editor.editor.insert_newline(),
        KeyCode::Tab if !control && !alt => editor.editor.insert_tab(),
        KeyCode::Backspace if !control && !alt => editor.editor.backspace(),
        KeyCode::Delete if !control && !alt => editor.editor.delete_forward(),
        KeyCode::Char(character) if !control && !alt => editor.editor.insert_char(character),
        _ => EditResult::Noop,
    };
    if result == EditResult::ExceedsBound {
        state.set_status("Note size limit reached; edit rejected.".to_owned(), true);
    }
    NoteEditorAction::Continue
}

/// Inserts one bracketed-paste event into the note editor as a single undo
/// unit. The pasted text is sanitized (control characters stripped, CRLF
/// normalized) before it reaches the document. Paste events outside the note
/// editor are ignored: single-line dialogs intentionally do not accept
/// multiline paste. The pasted payload arrives as an owned `String` from
/// crossterm; it is moved into a zeroizing wrapper immediately and the
/// wrapper drops before this function returns.
fn handle_editor_paste(state: &mut AppState, text: String) {
    let text = Zeroizing::new(text);
    match state.dialog.as_mut() {
        Some(Dialog::NoteEditor(editor)) => {
            if editor.is_preview() {
                return;
            }
            let sanitized = Zeroizing::new(super::note_editor::sanitize_note_paste(&text));
            if sanitized.is_empty() {
                return;
            }
            editor.clear_discard_armed();
            match editor.editor.insert_paste(sanitized.as_str()) {
                super::note_editor::EditResult::ExceedsBound => {
                    state.set_status(
                        "Paste exceeds the note size limit; not inserted.".to_owned(),
                        true,
                    );
                }
                super::note_editor::EditResult::Applied | super::note_editor::EditResult::Noop => {}
            }
        }
        Some(Dialog::Multiline(dialog)) => {
            let sanitized = Zeroizing::new(super::note_editor::sanitize_note_paste(&text));
            if sanitized.is_empty() {
                return;
            }
            if dialog.editor.insert_paste(sanitized.as_str())
                == super::note_editor::EditResult::ExceedsBound
            {
                state.set_status(
                    "Paste exceeds the input size limit; not inserted.".to_owned(),
                    true,
                );
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_lines)] // Flat modal router; arms delegate to one submit path each.
fn handle_dialog_key(
    service: &CredentialService,
    org: &OrgServices,
    state: &mut AppState,
    key: KeyEvent,
) {
    let Some(dialog) = state.dialog.take() else {
        state.mode = Mode::Normal;
        return;
    };
    match dialog {
        Dialog::Confirm(confirm) => match key.code {
            // Explicit `y` only: a destructive or authorizing action is never
            // approved by a stray Enter press.
            KeyCode::Char('y') => {
                state.mode = confirm.return_mode;
                match confirm.action {
                    ConfirmAction::RevealField => {
                        if let Some(field) = state.selected_field() {
                            let name = field.key.as_str().to_owned();
                            reveal_field(service, state, &name);
                        }
                    }
                    ConfirmAction::CopyField => {
                        if let Some(field) = state.selected_field() {
                            let name = field.key.as_str().to_owned();
                            copy_field(service, state, &name);
                        }
                    }
                    ConfirmAction::ClearFieldValue => {
                        update_field_value(service, state, MaskedUpdate::Clear);
                    }
                    ConfirmAction::DuplicateCredential => {
                        open_text_dialog(
                            state,
                            "Duplicate credential — new name",
                            false,
                            MAX_NAME_CHARS,
                            TextAction::DuplicateName,
                        );
                    }
                    ConfirmAction::RevealNote => reveal_note(org, state),
                    ConfirmAction::EditNoteContent => open_note_editor_for_existing(org, state),
                    ConfirmAction::CopyNote => copy_note_content(org, state),
                    ConfirmAction::RemoveNote => {
                        if let Some(note) = state.org.selected_note().cloned() {
                            let reference = note_reference(&note);
                            match org.notes.remove(None, &reference, note.revision, true) {
                                Ok(_) => {
                                    refresh_notes(org, state);
                                    state.set_status("Note archived.".to_owned(), false);
                                }
                                Err(error) => state.set_status(error.to_string(), true),
                            }
                        }
                    }
                    ConfirmAction::RemoveTag => {
                        let reference = state.org.pending.clone();
                        let revision = state.org.pending_revision;
                        match org.tags.remove(None, &reference, revision, true) {
                            Ok(_) => {
                                refresh_org(org, state);
                                state.set_status("Tag removed.".to_owned(), false);
                            }
                            Err(error) => state.set_status(error.to_string(), true),
                        }
                    }
                    ConfirmAction::RemoveFolder => {
                        if let Some(row) = state.org.selected_row().cloned() {
                            let strategy = match state.org.pending.as_str() {
                                "parent" => FolderRemoveStrategy::MoveContentsToParent,
                                "root" => FolderRemoveStrategy::MoveContentsToRoot,
                                "recursive" => FolderRemoveStrategy::Recursive,
                                _ => FolderRemoveStrategy::Empty,
                            };
                            let request = RemoveFolderRequest {
                                vault_id: None,
                                reference: row.id.clone(),
                                expected_revision: row.revision,
                                strategy,
                                confirmed: true,
                            };
                            match org.folders.remove(request) {
                                Ok(_) => {
                                    state.org.folder_filter = None;
                                    refresh_org(org, state);
                                    refresh_list_and_details(service, state);
                                    state.set_status("Folder removed.".to_owned(), false);
                                }
                                Err(error) => state.set_status(error.to_string(), true),
                            }
                        }
                    }
                    ConfirmAction::ConfirmKeyPassphraseChange
                    | ConfirmAction::ConfirmKeyCopy
                    | ConfirmAction::ConfirmKeyShare => {
                        confirm_key_flow(org, state, confirm.action);
                    }
                    ConfirmAction::RemoveProject
                    | ConfirmAction::RemoveEnvironment
                    | ConfirmAction::RemoveVariable
                    | ConfirmAction::RunExecution => {
                        super::projects::confirm(org, state, confirm.action);
                    }
                }
            }
            KeyCode::Esc => {
                if is_key_flow_confirm_action(confirm.action) {
                    state.security.flow = None;
                }
                state.mode = confirm.return_mode;
            }
            _ => state.dialog = Some(Dialog::Confirm(confirm)),
        },
        Dialog::TypePicker(picker) => handle_type_picker_key(state, picker, key),
        Dialog::ListPicker(mut picker) => match key.code {
            KeyCode::Esc => {
                super::projects::picker_cancelled(state, &picker.purpose);
                state.mode = picker.return_mode;
            }
            KeyCode::Char('j') | KeyCode::Down => {
                if picker.index + 1 < picker.rows.len() {
                    picker.index += 1;
                }
                state.dialog = Some(Dialog::ListPicker(picker));
            }
            KeyCode::Char('k') | KeyCode::Up => {
                picker.index = picker.index.saturating_sub(1);
                state.dialog = Some(Dialog::ListPicker(picker));
            }
            KeyCode::Enter => {
                let selected = picker.rows.get(picker.index).cloned();
                state.mode = picker.return_mode;
                if let Some((value, _label)) = selected {
                    submit_picker(service, org, state, &picker.purpose, &value);
                }
            }
            _ => state.dialog = Some(Dialog::ListPicker(picker)),
        },
        Dialog::NoteEditor(mut editor) => match note_editor_key(&mut editor, key, state) {
            NoteEditorAction::Save => finish_note_edit(org, state, editor),
            NoteEditorAction::Close => state.mode = editor.return_mode,
            NoteEditorAction::Continue => state.dialog = Some(Dialog::NoteEditor(editor)),
        },
        Dialog::Multiline(mut multiline) => {
            match super::projects::multiline_key(&mut multiline, key) {
                MultilineAction::Submit => {
                    let action = multiline.action;
                    let content = Zeroizing::new(multiline.editor.content().to_owned());
                    state.mode = multiline.return_mode;
                    submit_text(service, org, state, action, content);
                }
                MultilineAction::Cancel => state.mode = multiline.return_mode,
                MultilineAction::Continue => state.dialog = Some(Dialog::Multiline(multiline)),
            }
        }
        Dialog::Text(mut text) => match key.code {
            KeyCode::Esc => {
                if is_key_flow_text_action(text.action) {
                    state.security.flow = None;
                }
                state.mode = text.return_mode;
            }
            KeyCode::Backspace => {
                text.backspace();
                state.dialog = Some(Dialog::Text(text));
            }
            KeyCode::Delete => {
                text.delete();
                state.dialog = Some(Dialog::Text(text));
            }
            KeyCode::Left => {
                text.move_cursor(false);
                state.dialog = Some(Dialog::Text(text));
            }
            KeyCode::Right => {
                text.move_cursor(true);
                state.dialog = Some(Dialog::Text(text));
            }
            KeyCode::Home => {
                text.cursor_edge(false);
                state.dialog = Some(Dialog::Text(text));
            }
            KeyCode::End => {
                text.cursor_edge(true);
                state.dialog = Some(Dialog::Text(text));
            }
            KeyCode::Char(_) => {
                if let KeyCode::Char(character) = key.code
                    && plain_text_modifiers(key.modifiers)
                {
                    text.insert_char(character);
                }
                state.dialog = Some(Dialog::Text(text));
            }
            KeyCode::Enter => {
                let action = text.action;
                let buffer = std::mem::take(&mut text.buffer);
                state.mode = text.return_mode;
                submit_text(service, org, state, action, buffer);
            }
            _ => state.dialog = Some(Dialog::Text(text)),
        },
    }
}

// The buffer is taken by value deliberately: ownership of the zeroizing
// secret buffer transfers into this function so exactly one scope is
// responsible for dropping (and thereby zeroizing) it.
#[allow(clippy::needless_pass_by_value)]
#[allow(clippy::too_many_lines)] // Flat action router; every arm is one service call plus refresh.
fn submit_text(
    service: &CredentialService,
    org: &OrgServices,
    state: &mut AppState,
    action: TextAction,
    buffer: Zeroizing<String>,
) {
    // Project workflows own their zeroizing buffer when they handle the
    // action; otherwise it flows back here unchanged.
    let Some(buffer) = super::projects::submit_text(org, state, action, buffer) else {
        return;
    };
    match action {
        TextAction::KeyFlowDestinationPath
        | TextAction::KeyFlowCurrentPassphrase
        | TextAction::KeyFlowNewPassphrase
        | TextAction::KeyFlowConfirmPassphrase => {
            submit_key_flow_text(org, state, action, buffer);
        }
        TextAction::DuplicateName => {
            let Some(reference) = selected_reference(state) else {
                return;
            };
            match service.duplicate_credential(&DuplicateCredentialRequest {
                vault_id: None,
                reference,
                new_name: buffer.as_str().to_owned(),
                explicitly_authorized: true,
            }) {
                Ok(receipt) => {
                    state.set_status(format!("Duplicated (id {}).", receipt.credential_id), false);
                    refresh_list_and_details(service, state);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
        }
        TextAction::RemoveConfirmation => {
            let (Some(reference), Some(revision)) =
                (selected_reference(state), selected_revision(state))
            else {
                state.set_status("Open the credential details before removing.", true);
                return;
            };
            match service.remove_credential(&RemoveCredentialRequest {
                vault_id: None,
                reference,
                expected_revision: revision,
                confirmation_name: buffer.as_str().to_owned(),
            }) {
                Ok(_) => {
                    state.details = None;
                    state.mode = Mode::Normal;
                    state.set_status("Credential removed.", false);
                    refresh_list_and_details(service, state);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
        }
        TextAction::EditFieldValue => {
            let Some(field) = state.selected_field() else {
                return;
            };
            match input_from_text(field.field_type, field.sensitive, buffer.as_str()) {
                Ok(input) => update_field_value(service, state, MaskedUpdate::Replace(input)),
                Err(error) => state.set_status(error.to_string(), true),
            }
        }
        TextAction::AddFieldKey => {
            buffer.as_str().clone_into(&mut state.add_field.key);
            open_text_dialog(
                state,
                "Field label",
                false,
                MAX_NAME_CHARS,
                TextAction::AddFieldLabel,
            );
        }
        TextAction::AddFieldLabel => {
            buffer.as_str().clone_into(&mut state.add_field.label);
            // The text-dialog submit path has already restored the originating
            // mode, so `state.mode` here is the mode the whole chain returns to.
            state.dialog = Some(Dialog::TypePicker(TypePicker {
                index: 0,
                return_mode: state.mode,
            }));
            state.mode = Mode::ConfirmDialog;
        }
        TextAction::AddFieldValue => add_custom_field(service, state, buffer.as_str()),
        TextAction::RenameCredential => submit_rename(service, state, buffer.as_str()),
        TextAction::EditDescription => submit_description(service, state, buffer.as_str()),
        TextAction::RelabelField => submit_relabel(service, state, buffer.as_str()),
        TextAction::CreateFolder => {
            let parent = state.org.selected_row().map(|row| row.id.clone());
            match org.folders.create(CreateFolderRequest {
                vault_id: None,
                parent,
                name: buffer.as_str().to_owned(),
                description: None,
                icon: None,
                color: None,
                sort_order: 0,
            }) {
                Ok(_) => {
                    refresh_org(org, state);
                    state.set_status("Folder created.".to_owned(), false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
        }
        TextAction::RenameFolder => {
            if let Some(row) = state.org.selected_row().cloned() {
                match org.folders.update(UpdateFolderRequest {
                    vault_id: None,
                    reference: row.id.clone(),
                    expected_revision: row.revision,
                    name: MaskedUpdate::Replace(buffer.as_str().to_owned()),
                    description: MaskedUpdate::Keep,
                    icon: MaskedUpdate::Keep,
                    color: MaskedUpdate::Keep,
                    sort_order: MaskedUpdate::Keep,
                }) {
                    Ok(_) => {
                        refresh_org(org, state);
                        state.set_status("Folder renamed.".to_owned(), false);
                    }
                    Err(error) => state.set_status(error.to_string(), true),
                }
            }
        }
        TextAction::EditFolderDescription => {
            if let Some(row) = state.org.selected_row().cloned() {
                match org.folders.update(UpdateFolderRequest {
                    vault_id: None,
                    reference: row.id.clone(),
                    expected_revision: row.revision,
                    name: MaskedUpdate::Keep,
                    description: MaskedUpdate::Replace(buffer.as_str().to_owned()),
                    icon: MaskedUpdate::Keep,
                    color: MaskedUpdate::Keep,
                    sort_order: MaskedUpdate::Keep,
                }) {
                    Ok(_) => {
                        refresh_org(org, state);
                        state.set_status("Folder description updated.".to_owned(), false);
                    }
                    Err(error) => state.set_status(error.to_string(), true),
                }
            }
        }
        TextAction::CreateTag => {
            match org.tags.create(CreateTagRequest {
                vault_id: None,
                name: buffer.as_str().to_owned(),
                color: None,
            }) {
                Ok(_) => {
                    refresh_org(org, state);
                    state.set_status("Tag created.".to_owned(), false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
        }
        TextAction::RenameTag => {
            let reference = state.org.pending.clone();
            let revision = state.org.pending_revision;
            match org.tags.update(UpdateTagRequest {
                vault_id: None,
                reference,
                expected_revision: revision,
                name: MaskedUpdate::Replace(buffer.as_str().to_owned()),
                color: MaskedUpdate::Keep,
            }) {
                Ok(_) => {
                    refresh_org(org, state);
                    state.set_status("Tag renamed.".to_owned(), false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
        }
        TextAction::NoteTitle => {
            let attached = state.org.pending == "attached";
            let credential_id = if attached {
                state
                    .selected_summary()
                    .map(|summary| summary.id.as_str().to_owned())
            } else {
                None
            };
            state.org.pending.clear();
            state.dialog = Some(Dialog::NoteEditor(Box::new(NoteEditor::for_create(
                format!("New note: {}", buffer.as_str()),
                buffer.as_str().to_owned(),
                credential_id,
                Mode::Normal,
            ))));
            state.mode = Mode::ConfirmDialog;
        }
        TextAction::RenameNote => {
            if let Some(note) = state.org.selected_note().cloned() {
                let reference = note_reference(&note);
                match org.notes.update(UpdateNoteRequest {
                    vault_id: None,
                    reference,
                    expected_revision: note.revision,
                    title: MaskedUpdate::Replace(buffer.as_str().to_owned()),
                    content: MaskedUpdate::Keep,
                    format: MaskedUpdate::Keep,
                    sensitivity: MaskedUpdate::Keep,
                    folder: MaskedUpdate::Keep,
                    tags: MaskedUpdate::Keep,
                    pinned: MaskedUpdate::Keep,
                    confirm_sensitivity_downgrade: false,
                }) {
                    Ok(_) => {
                        refresh_notes(org, state);
                        state.set_status("Note renamed.".to_owned(), false);
                    }
                    Err(error) => state.set_status(error.to_string(), true),
                }
            }
        }
        TextAction::EditNoteTags => {
            if let Some(note) = state.org.selected_note().cloned() {
                let reference = note_reference(&note);
                let tags: Vec<String> = buffer
                    .split(',')
                    .map(str::trim)
                    .filter(|tag| !tag.is_empty())
                    .map(str::to_owned)
                    .collect();
                match org.notes.update(UpdateNoteRequest {
                    vault_id: None,
                    reference,
                    expected_revision: note.revision,
                    title: MaskedUpdate::Keep,
                    content: MaskedUpdate::Keep,
                    format: MaskedUpdate::Keep,
                    sensitivity: MaskedUpdate::Keep,
                    folder: MaskedUpdate::Keep,
                    tags: MaskedUpdate::Replace(tags),
                    pinned: MaskedUpdate::Keep,
                    confirm_sensitivity_downgrade: false,
                }) {
                    Ok(_) => {
                        refresh_notes(org, state);
                        state.set_status("Note tags updated.".to_owned(), false);
                    }
                    Err(error) => state.set_status(error.to_string(), true),
                }
            }
        }
        // Project and run-builder actions were routed above and never reach
        // this credential/notes router.
        _ => {}
    }
}

/// Handles a confirmed generic picker selection. Every purpose maps onto one
/// shared-service operation; there is no picker-only logic.
#[allow(clippy::too_many_lines)] // Flat purpose router; each arm is one service operation.
fn submit_picker(
    service: &CredentialService,
    org: &OrgServices,
    state: &mut AppState,
    purpose: &PickerPurpose,
    value: &str,
) {
    if super::projects::submit_picker(org, state, purpose, value) {
        return;
    }
    if super::usage::submit_picker(org, state, purpose, value) {
        return;
    }
    match purpose {
        PickerPurpose::MoveCredentialsToFolder => {
            let target = if value.is_empty() { None } else { Some(value) };
            move_credentials(org, state, target);
            refresh_list_and_details(service, state);
        }
        PickerPurpose::MoveFolderToParent => {
            if let Some(row) = state.org.selected_row().cloned() {
                let parent = if value.is_empty() { None } else { Some(value) };
                match org.folders.move_folder(None, &row.id, row.revision, parent) {
                    Ok(_) => {
                        refresh_org(org, state);
                        state.set_status("Folder moved.".to_owned(), false);
                    }
                    Err(error) => state.set_status(error.to_string(), true),
                }
            }
        }
        PickerPurpose::FolderRemoveStrategy => {
            let Some(row) = state.org.selected_row().cloned() else {
                return;
            };
            let strategy_label = match value {
                "parent" => "move contents to parent",
                "root" => "move contents to vault root",
                "recursive" => "recursively archive all contents",
                _ => "remove only when empty",
            };
            value.clone_into(&mut state.org.pending);
            open_confirm(
                state,
                "Remove folder",
                vec![
                    format!("Remove folder '{}'?", row.path),
                    format!("Strategy: {strategy_label}."),
                    "Removal is archived/tombstoned inside the encrypted vault.".to_owned(),
                ],
                ConfirmAction::RemoveFolder,
            );
        }
        PickerPurpose::AssignTag => {
            if state.org.pending == "rename" {
                if let Some(tag) = state.org.tags.iter().find(|tag| tag.name == value).cloned() {
                    state.org.pending.clone_from(&tag.id);
                    state.org.pending_revision = tag.revision;
                    open_text_dialog(
                        state,
                        format!("New name for tag '{}'", tag.name),
                        false,
                        MAX_NAME_CHARS,
                        TextAction::RenameTag,
                    );
                }
                return;
            }
            if let Some(reference) = selected_reference(state) {
                match org.tags.assign(None, &reference, None, &[value.to_owned()]) {
                    Ok(_) => {
                        refresh_details(service, state);
                        refresh_org(org, state);
                        state.set_status(format!("Tag '{value}' assigned."), false);
                    }
                    Err(error) => state.set_status(error.to_string(), true),
                }
            }
        }
        PickerPurpose::UnassignTag => {
            if state.org.pending == "remove" {
                if let Some(tag) = state.org.tags.iter().find(|tag| tag.name == value).cloned() {
                    state.org.pending.clone_from(&tag.name);
                    state.org.pending_revision = tag.revision;
                    open_confirm(
                        state,
                        "Remove tag",
                        vec![
                            format!("Remove tag '{}' everywhere?", tag.name),
                            format!(
                                "Used by {} credential(s) and {} note(s).",
                                tag.usage_count, tag.note_usage_count
                            ),
                            "Associations are removed; credentials and notes are preserved."
                                .to_owned(),
                        ],
                        ConfirmAction::RemoveTag,
                    );
                }
                return;
            }
            if let Some(reference) = selected_reference(state) {
                match org
                    .tags
                    .unassign(None, &reference, None, &[value.to_owned()])
                {
                    Ok(_) => {
                        refresh_details(service, state);
                        refresh_org(org, state);
                        state.set_status(format!("Tag '{value}' unassigned."), false);
                    }
                    Err(error) => state.set_status(error.to_string(), true),
                }
            }
        }
        PickerPurpose::AddTagFilter => {
            if !state.org.tag_filter.iter().any(|tag| tag == value) {
                state.org.tag_filter.push(value.to_owned());
            }
            state.offset = 0;
            refresh_list_and_details(service, state);
            state.set_status(
                format!("Filtering by tags: {}", state.org.tag_filter.join(", ")),
                false,
            );
        }
        PickerPurpose::MergeTagSource => {
            if let Some(tag) = state.org.tags.iter().find(|tag| tag.name == value).cloned() {
                state.org.pending.clone_from(&tag.name);
                state.org.pending_revision = tag.revision;
                let rows = tag_picker_rows(state)
                    .into_iter()
                    .filter(|(name, _)| name != value)
                    .collect();
                open_list_picker(
                    state,
                    "Merge INTO which tag?".to_owned(),
                    rows,
                    PickerPurpose::MergeTagTarget,
                );
            }
        }
        PickerPurpose::MergeTagTarget => {
            let source = state.org.pending.clone();
            let revision = state.org.pending_revision;
            match org.tags.merge(None, &source, value, revision) {
                Ok(_) => {
                    refresh_org(org, state);
                    refresh_details(service, state);
                    state.set_status(format!("Tag '{source}' merged into '{value}'."), false);
                }
                Err(error) => state.set_status(error.to_string(), true),
            }
        }
        PickerPurpose::NoteFolder => {
            if let Some(note) = state.org.selected_note().cloned() {
                let reference = note_reference(&note);
                let folder = if value.is_empty() {
                    MaskedUpdate::Clear
                } else {
                    MaskedUpdate::Replace(value.to_owned())
                };
                match org.notes.update(UpdateNoteRequest {
                    vault_id: None,
                    reference,
                    expected_revision: note.revision,
                    title: MaskedUpdate::Keep,
                    content: MaskedUpdate::Keep,
                    format: MaskedUpdate::Keep,
                    sensitivity: MaskedUpdate::Keep,
                    folder,
                    tags: MaskedUpdate::Keep,
                    pinned: MaskedUpdate::Keep,
                    confirm_sensitivity_downgrade: false,
                }) {
                    Ok(_) => {
                        refresh_notes(org, state);
                        state.set_status("Note folder updated.".to_owned(), false);
                    }
                    Err(error) => state.set_status(error.to_string(), true),
                }
            }
        }
        // Project and usage purposes were routed above.
        _ => {}
    }
}

/// Persists the note editor buffer through the shared note service. On any
/// service error the editor is restored into the dialog with the buffer
/// intact, so a transient failure or revision conflict never destroys the
/// operator's editing session; on success the editor drops and its zeroizing
/// buffer plus undo fragments are scrubbed. A changed format is persisted
/// with `MaskedUpdate::Replace`; an unchanged format keeps the stored value
/// without a gratuitous revision bump.
#[allow(clippy::needless_pass_by_value)] // Owning the editor moves the zeroizing content buffer into this scope so it is scrubbed on drop.
fn finish_note_edit(org: &OrgServices, state: &mut AppState, editor: Box<NoteEditor>) {
    state.mode = editor.return_mode;
    if editor.editor.content().trim().is_empty() {
        state.set_status("Note content is empty; not saved.".to_owned(), true);
        return;
    }
    let format = editor.format();
    let format_update = if editor.format_changed() {
        MaskedUpdate::Replace(format)
    } else {
        MaskedUpdate::Keep
    };
    // One bounded transient copy (<= MAX_NOTE_BYTES) inside the zeroizing
    // SecretString: the editor keeps its own buffer so the session survives
    // a failed save and can be retried or cancelled explicitly.
    let content = SecretString::new(editor.editor.content().to_owned());
    let result = if let Some(note_id) = editor.note_id.clone() {
        let reference = NoteReference {
            reference: note_id,
            credential: None,
        };
        org.notes
            .update(UpdateNoteRequest {
                vault_id: None,
                reference,
                expected_revision: editor.expected_revision,
                title: MaskedUpdate::Keep,
                content: MaskedUpdate::Replace(content),
                format: format_update,
                sensitivity: MaskedUpdate::Keep,
                folder: MaskedUpdate::Keep,
                tags: MaskedUpdate::Keep,
                pinned: MaskedUpdate::Keep,
                confirm_sensitivity_downgrade: false,
            })
            .map(|_| "Note updated.")
    } else {
        org.notes
            .create(CreateNoteRequest {
                vault_id: None,
                title: editor.note_title.clone(),
                content,
                format,
                sensitivity: NoteSensitivity::Sensitive,
                credential: editor.credential_id.clone().map(CredentialReference::Id),
                folder: None,
                tags: vec![],
                pinned: false,
            })
            .map(|_| "Secure note created.")
    };
    match result {
        Ok(message) => {
            refresh_notes(org, state);
            state.set_status(message.to_owned(), false);
        }
        Err(error) => {
            state.set_status(error.to_string(), true);
            // Restore the editing session: content, cursor, undo history and
            // format selection are all preserved for retry or explicit cancel.
            state.dialog = Some(Dialog::NoteEditor(editor));
            state.mode = Mode::ConfirmDialog;
        }
    }
}

fn submit_rename(service: &CredentialService, state: &mut AppState, new_name: &str) {
    let (Some(reference), Some(revision)) = (selected_reference(state), selected_revision(state))
    else {
        state.set_status(
            "Credential details are unavailable; refresh before renaming.",
            true,
        );
        return;
    };
    match service.rename_credential(RenameCredentialRequest {
        vault_id: None,
        reference,
        expected_revision: revision,
        new_name: new_name.to_owned(),
    }) {
        Ok(_) => {
            state.set_status("Credential renamed.", false);
            refresh_list_and_details(service, state);
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
}

fn submit_description(service: &CredentialService, state: &mut AppState, text: &str) {
    let (Some(reference), Some(revision)) = (selected_reference(state), selected_revision(state))
    else {
        state.set_status(
            "Credential details are unavailable; refresh before editing.",
            true,
        );
        return;
    };
    // Empty input is the explicit clear convenience stated in the dialog
    // title; every other byte sequence is a replacement. The service owns the
    // authoritative description validation.
    let description = if text.is_empty() {
        MaskedUpdate::Clear
    } else {
        MaskedUpdate::Replace(text.to_owned())
    };
    match service.update_credential(UpdateCredentialRequest {
        vault_id: None,
        reference,
        expected_revision: revision,
        name: MaskedUpdate::Keep,
        description,
        tags: MaskedUpdate::Keep,
        expires_at: MaskedUpdate::Keep,
        rotation_interval_days: MaskedUpdate::Keep,
        field_updates: vec![],
    }) {
        Ok(_) => {
            state.set_status("Description updated.", false);
            refresh_list_and_details(service, state);
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
}

fn submit_relabel(service: &CredentialService, state: &mut AppState, new_label: &str) {
    let (Some(reference), Some(revision), Some(field_key)) = (
        selected_reference(state),
        selected_revision(state),
        state
            .selected_field()
            .map(|field| field.key.as_str().to_owned()),
    ) else {
        state.set_status("Select a custom field before relabeling.", true);
        return;
    };
    // Only the display label is submitted. The stable key and field id never
    // appear in this request and cannot change here; typed validation,
    // unsupported-template, and conflict outcomes from the shared service are
    // surfaced in the status line.
    match service.update_custom_field_label(&UpdateCustomFieldLabelRequest {
        vault_id: None,
        reference,
        expected_revision: revision,
        field_key,
        new_label: new_label.to_owned(),
    }) {
        Ok(_) => {
            state.set_status("Field label updated.", false);
            refresh_details(service, state);
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
}

fn add_custom_field(service: &CredentialService, state: &mut AppState, value: &str) {
    let (Some(reference), Some(revision)) = (selected_reference(state), selected_revision(state))
    else {
        state.set_status("Open the credential details before adding a field.", true);
        return;
    };
    let draft = std::mem::take(&mut state.add_field);
    let input = if value.is_empty() {
        None
    } else {
        match input_from_text(draft.field_type, draft.sensitive, value) {
            Ok(input) => Some(input),
            Err(error) => {
                state.set_status(error.to_string(), true);
                return;
            }
        }
    };
    match service.add_field(AddFieldRequest {
        vault_id: None,
        reference,
        expected_revision: revision,
        field: CustomFieldInput {
            key: draft.key,
            label: draft.label,
            description: None,
            field_type: draft.field_type,
            required: false,
            repeatable: false,
            sensitive: Some(draft.sensitive),
            validation: ValidationConstraints::default(),
            value: input,
        },
    }) {
        Ok(_) => {
            state.set_status("Field added.", false);
            refresh_details(service, state);
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
}

fn update_field_value(
    service: &CredentialService,
    state: &mut AppState,
    value: MaskedUpdate<FieldValueInput>,
) {
    let (Some(reference), Some(revision), Some(field)) = (
        selected_reference(state),
        selected_revision(state),
        state
            .selected_field()
            .map(|field| field.key.as_str().to_owned()),
    ) else {
        return;
    };
    match service.update_field(UpdateFieldRequest {
        vault_id: None,
        reference,
        expected_revision: revision,
        field_key: field,
        value,
    }) {
        Ok(_) => {
            state.set_status("Field updated.", false);
            refresh_details(service, state);
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
}

fn reveal_field(service: &CredentialService, state: &mut AppState, field_key: &str) {
    let Some(reference) = selected_reference(state) else {
        return;
    };
    match service.reveal_field(&RevealFieldRequest {
        vault_id: None,
        reference,
        field_key: field_key.to_owned(),
        confirmed: true,
    }) {
        Ok(value) => {
            state.reveal = Some(RevealState {
                title: field_key.to_owned(),
                body: revealed_to_secret(&value),
                return_to: state.mode,
                scroll: 0,
                visible: std::cell::Cell::new(0),
            });
            state.mode = Mode::RevealView;
        }
        Err(error) => state.set_status(error.to_string(), true),
    }
}

fn copy_field(service: &CredentialService, state: &mut AppState, field_key: &str) {
    let Some(reference) = selected_reference(state) else {
        return;
    };
    match service.copy_field(&CopyFieldRequest {
        vault_id: None,
        reference,
        field_key: field_key.to_owned(),
        confirmed: true,
        auto_clear_seconds: Some(CLIPBOARD_CLEAR_SECONDS),
    }) {
        Ok(()) => state.set_status(
            format!("Copied to clipboard (auto-clears in {CLIPBOARD_CLEAR_SECONDS}s)."),
            false,
        ),
        Err(error) => state.set_status(error.to_string(), true),
    }
}

/// Copies the selected note's content through the authorized note service.
fn copy_note_content(org: &OrgServices, state: &mut AppState) {
    let Some(note) = state.org.selected_note() else {
        return;
    };
    let reference = note_reference(note);
    match org.notes.copy_content(
        None,
        &reference,
        note.sensitivity == "sensitive",
        Some(CLIPBOARD_CLEAR_SECONDS),
    ) {
        Ok(()) => state.set_status("Note copied; clipboard auto-clears.", false),
        Err(error) => state.set_status(error.to_string(), true),
    }
}

fn handle_reveal_key(
    service: &CredentialService,
    org: &OrgServices,
    state: &mut AppState,
    key: KeyEvent,
) {
    match key.code {
        KeyCode::Esc | KeyCode::Char('q') => state.clear_reveal(),
        KeyCode::Down | KeyCode::Char('j') => scroll_reveal(state, 1),
        KeyCode::Up | KeyCode::Char('k') => scroll_reveal(state, -1),
        KeyCode::PageDown => scroll_reveal(state, 10),
        KeyCode::PageUp => scroll_reveal(state, -10),
        KeyCode::Home => scroll_reveal_to(state, 0),
        KeyCode::End => scroll_reveal_to(state, u16::MAX),
        // Clipboard exposure is an independently authorized action and shares
        // the exact details-pane copy path, including its explicit confirm.
        // The revealed value is dropped before the confirm opens so plaintext
        // never stays visible behind a dialog.
        KeyCode::Char('c') => {
            let return_to = state.reveal.as_ref().map(|reveal| reveal.return_to);
            state.clear_reveal();
            match return_to {
                Some(Mode::Details) | None => {
                    state.mode = Mode::Details;
                    copy_action(service, state);
                }
                // A note reveal must never fall through to the details pane:
                // `state.details` can still hold an unrelated credential.
                Some(_) => copy_note_content(org, state),
            }
        }
        _ => {}
    }
}

/// Last scroll offset that still changes the rendered window.
fn reveal_last_start(reveal: &crate::presentation::tui::state::RevealState) -> u16 {
    let lines = u16::try_from(reveal.body.expose_secret().lines().count()).unwrap_or(u16::MAX);
    lines.saturating_sub(reveal.visible.get().max(1))
}

fn scroll_reveal(state: &mut AppState, delta: i32) {
    let Some(reveal) = state.reveal.as_mut() else {
        return;
    };
    let last = reveal_last_start(reveal);
    let next = i32::from(reveal.scroll) + delta;
    reveal.scroll = u16::try_from(next.clamp(0, i32::from(last))).unwrap_or(0);
}

fn scroll_reveal_to(state: &mut AppState, line: u16) {
    let Some(reveal) = state.reveal.as_mut() else {
        return;
    };
    reveal.scroll = line.min(reveal_last_start(reveal));
}

fn handle_create_key(service: &CredentialService, state: &mut AppState, key: KeyEvent) {
    let Some(flow) = state.create.take() else {
        state.mode = Mode::Normal;
        return;
    };
    match flow {
        CreateFlow::PickTemplate {
            mut index,
            templates,
        } => match key.code {
            KeyCode::Esc => state.mode = Mode::Normal,
            KeyCode::Char('j') | KeyCode::Down => {
                index = (index + 1).min(templates.len().saturating_sub(1));
                state.create = Some(CreateFlow::PickTemplate { index, templates });
            }
            KeyCode::Char('k') | KeyCode::Up => {
                index = index.saturating_sub(1);
                state.create = Some(CreateFlow::PickTemplate { index, templates });
            }
            KeyCode::Enter => {
                let id = templates[index].id.clone();
                match service.template_details(&id) {
                    Ok(detail) => {
                        state.create =
                            Some(CreateFlow::FillForm(super::state::CreateForm::new(detail)));
                    }
                    Err(error) => {
                        state.set_status(error.to_string(), true);
                        state.mode = Mode::Normal;
                    }
                }
            }
            _ => state.create = Some(CreateFlow::PickTemplate { index, templates }),
        },
        CreateFlow::FillForm(mut form) => {
            let row_count = form.entries.len() + 1; // name row + field rows
            let focus_row = if form.focus == super::state::CreateForm::NAME_ROW {
                0
            } else {
                form.focus + 1
            };
            match key.code {
                KeyCode::Esc => state.mode = Mode::Normal,
                KeyCode::Tab | KeyCode::Down => {
                    let next = (focus_row + 1).min(row_count - 1);
                    form.focus = if next == 0 {
                        super::state::CreateForm::NAME_ROW
                    } else {
                        next - 1
                    };
                    state.create = Some(CreateFlow::FillForm(form));
                }
                KeyCode::BackTab | KeyCode::Up => {
                    let prev = focus_row.saturating_sub(1);
                    form.focus = if prev == 0 {
                        super::state::CreateForm::NAME_ROW
                    } else {
                        prev - 1
                    };
                    state.create = Some(CreateFlow::FillForm(form));
                }
                KeyCode::Backspace => {
                    if form.focus == super::state::CreateForm::NAME_ROW {
                        form.name.pop();
                    } else if let Some(entry) = form.entries.get_mut(form.focus) {
                        entry.buffer.pop();
                    }
                    state.create = Some(CreateFlow::FillForm(form));
                }
                KeyCode::Enter => {
                    if focus_row + 1 < row_count {
                        let next = focus_row + 1;
                        form.focus = next - 1;
                        state.create = Some(CreateFlow::FillForm(form));
                    } else {
                        submit_create(service, state, form);
                    }
                }
                KeyCode::Char(_) => {
                    // Same input rule as every other text surface: modified
                    // keys are shortcuts, control characters never enter.
                    if form.focus == super::state::CreateForm::NAME_ROW {
                        text_input_char(&mut form.name, key, MAX_NAME_CHARS);
                    } else if let Some(entry) = form.entries.get_mut(form.focus) {
                        text_input_char(&mut entry.buffer, key, MAX_VALUE_CHARS);
                    }
                    state.create = Some(CreateFlow::FillForm(form));
                }
                _ => state.create = Some(CreateFlow::FillForm(form)),
            }
        }
    }
}

fn submit_create(
    service: &CredentialService,
    state: &mut AppState,
    form: super::state::CreateForm,
) {
    let mut values = Vec::new();
    for entry in &form.entries {
        if entry.buffer.is_empty() {
            continue;
        }
        match input_from_text(entry.field_type, entry.sensitive, &entry.buffer) {
            Ok(input) => values.push(TemplateValueInput {
                key: entry.key.clone(),
                value: input,
            }),
            Err(error) => {
                state.set_status(format!("{}: {}", entry.label, error), true);
                state.create = Some(CreateFlow::FillForm(form));
                return;
            }
        }
    }
    match service.create_credential(CreateCredentialRequest {
        vault_id: None,
        template_id: form.template.id.clone(),
        name: form.name.clone(),
        description: None,
        folder: None,
        tags: vec![],
        expires_at: None,
        rotation_interval_days: None,
        template_values: values,
        custom_fields: vec![],
    }) {
        Ok(receipt) => {
            state.mode = Mode::Normal;
            state.set_status(
                format!("Credential created (id {}).", receipt.credential_id),
                false,
            );
            refresh_list_and_details(service, state);
        }
        Err(error) => {
            state.set_status(error.to_string(), true);
            state.create = Some(CreateFlow::FillForm(form));
        }
    }
}

/// Converts an authorized reveal into a single display buffer. The buffer is
/// held as `SecretString` so `Debug`/logging cannot leak it.
fn revealed_to_secret(value: &RevealedFieldValue) -> SecretString {
    let text = match value {
        RevealedFieldValue::Empty => String::new(),
        RevealedFieldValue::Text(text) => text.clone(),
        RevealedFieldValue::Secret(secret) => secret.expose_secret().to_owned(),
        RevealedFieldValue::Number(number) => number.to_string(),
        RevealedFieldValue::Boolean(flag) => flag.to_string(),
        RevealedFieldValue::MultipleText(values) => values.join("\n"),
        RevealedFieldValue::MultipleSecret(values) | RevealedFieldValue::RecoveryCodes(values) => {
            values
                .iter()
                .map(|value| value.expose_secret().to_owned())
                .collect::<Vec<_>>()
                .join("\n")
        }
        RevealedFieldValue::EnvironmentMap(entries) => entries
            .iter()
            .map(|entry| {
                let rendered = match &entry.value {
                    EnvironmentMapValueInput::Text(text) => text.clone(),
                    EnvironmentMapValueInput::Secret(secret) => secret.expose_secret().to_owned(),
                };
                format!("{}={rendered}", entry.key)
            })
            .collect::<Vec<_>>()
            .join("\n"),
    };
    SecretString::new(text)
}

/// Maps a typed credential error to the stable CLI error family used by
/// `kavrix tui` startup failures.
pub(crate) fn app_error(error: &CredentialError) -> AppError {
    use crate::core::errors::ErrorCode;
    let code = match error {
        CredentialError::Validation(_) => ErrorCode::UsageError,
        CredentialError::Locked | CredentialError::Authentication => {
            ErrorCode::AuthenticationFailed
        }
        CredentialError::NotFound => ErrorCode::CredentialMissing,
        CredentialError::AuthorizationDenied => ErrorCode::AuthorizationDenied,
        CredentialError::Storage => ErrorCode::DatastoreFailure,
        CredentialError::Malformed | CredentialError::Crypto => ErrorCode::SecurityIntegrityFailure,
        CredentialError::ConfirmationRequired => ErrorCode::ConfirmationRequired,
        _ => ErrorCode::UnclassifiedFailure,
    };
    AppError::new(code, error.to_string())
}

#[cfg(test)]
mod tests {
    use ratatui::Terminal;
    use ratatui::backend::{Backend as _, TestBackend};
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    use super::super::state::{
        AppState, Dialog, KeyFlowKind, KeyFlowStep, Mode, NoteEditor, PALETTE_ENTRIES,
        PaletteState, RevealState, TextAction, TuiAction, TypePicker, View,
    };
    use super::super::theme::{Theme, ThemeId};
    use super::super::usage::ExecutionRow;
    use crate::modules::credential::domain::{
        CopyPolicy, CredentialDetails, CredentialField, CredentialFieldType, CredentialId,
        CredentialSummary, ExportPolicy, FieldKey, FieldOrigin, FieldValueState,
        ReauthenticationPolicy, RevealPolicy, TemplateId, ValidationConstraints, VaultId,
    };
    use crate::modules::note::NoteFormat;
    use crate::security::secrets::SecretString;

    fn theme() -> Theme {
        Theme::resolve(ThemeId::Gold, true, false)
    }

    fn summary(name: &str) -> CredentialSummary {
        CredentialSummary {
            id: CredentialId::new(format!("id_{name}")).unwrap(),
            vault_id: VaultId::new("vault_1").unwrap(),
            name: name.to_owned(),
            description: Some("synthetic description".to_owned()),
            template_id: TemplateId::new("login").unwrap(),
            tags: vec!["synthetic".to_owned()],
            folder_id: None,
            tag_ids: vec![],
            created_at: "2024-01-01T00:00:00Z".to_owned(),
            updated_at: "2024-01-02T00:00:00Z".to_owned(),
            revision: 2,
            deleted_at: None,
            expires_at: None,
        }
    }

    fn field(key: &str, sensitive: bool) -> CredentialField {
        field_with_origin(key, sensitive, FieldOrigin::Template)
    }

    fn field_with_origin(key: &str, sensitive: bool, origin: FieldOrigin) -> CredentialField {
        CredentialField {
            id: format!("field_{key}"),
            key: FieldKey::new(key).unwrap(),
            label: key.to_owned(),
            description: None,
            field_type: CredentialFieldType::Password,
            origin,
            required: true,
            sensitive,
            repeatable: false,
            copyable: true,
            searchable_locally: false,
            show_in_preview: false,
            copy_policy: CopyPolicy::Confirm,
            reveal_policy: RevealPolicy::Confirm,
            reauthentication_policy: ReauthenticationPolicy::Never,
            export_policy: ExportPolicy::EncryptedOnly,
            sort_order: 0,
            validation: ValidationConstraints::default(),
            value_state: FieldValueState::Present {
                redacted: true,
                element_count: 1,
            },
        }
    }

    fn details() -> CredentialDetails {
        CredentialDetails {
            id: CredentialId::new("id_alpha").unwrap(),
            vault_id: VaultId::new("vault_1").unwrap(),
            name: "alpha".to_owned(),
            description: Some("synthetic login".to_owned()),
            template_id: TemplateId::new("login").unwrap(),
            template_version: 1,
            fields: vec![field("password", true), field("username", false)],
            tags: vec![],
            folder_id: None,
            tag_ids: vec![],
            created_at: "2024-01-01T00:00:00Z".to_owned(),
            updated_at: "2024-01-02T00:00:00Z".to_owned(),
            expires_at: None,
            rotation_interval_days: None,
            last_rotated_at: None,
            last_verified_at: None,
            revision: 2,
            deleted_at: None,
            favorite: false,
            production_sensitive: true,
        }
    }

    fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect()
    }

    /// Reassembles the frame row by row, skipping the continuation cells of
    /// wide graphemes so CJK/emoji user data reads as it was authored.
    fn buffer_rows(terminal: &Terminal<TestBackend>) -> Vec<String> {
        let buffer = terminal.backend().buffer();
        let area = *buffer.area();
        (area.top()..area.bottom())
            .map(|y| {
                let mut row = String::new();
                let mut x = area.left();
                while x < area.right() {
                    let symbol = buffer[(x, y)].symbol();
                    row.push_str(symbol);
                    let width = super::super::components::display_width(symbol).max(1);
                    x += u16::try_from(width).unwrap();
                }
                row.trim_end().to_owned()
            })
            .collect()
    }

    /// Asserts that the only non-ASCII characters in the frame belong to
    /// user-authored content: every chrome string must be printable ASCII
    /// under `--ascii`.
    fn assert_ascii_chrome(terminal: &Terminal<TestBackend>, user_content: &str) {
        let allowed: std::collections::BTreeSet<char> =
            user_content.chars().filter(|c| !c.is_ascii()).collect();
        for row in buffer_rows(terminal) {
            for character in row.chars().filter(|c| !c.is_ascii()) {
                assert!(
                    allowed.contains(&character),
                    "non-ASCII chrome character {character:?} reached the buffer: {row:?}"
                );
            }
        }
    }

    #[test]
    fn renders_names_and_masked_states_without_plaintext() {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = AppState::new(Some("vault_1".to_owned()));
        state.credentials = vec![summary("alpha"), summary("beta")];
        state.total = 2;
        state.details = Some(details());
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("alpha"));
        assert!(text.contains("beta"));
        assert!(text.contains("present (masked)"));
        assert!(!text.contains("synthetic-secret-canary"));
        assert!(!text.contains("hunter2"));
    }

    #[test]
    fn sensitive_details_do_not_render_values() {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = AppState::new(None);
        state.credentials = vec![summary("prod-database")];
        state.details = Some(details());
        state.mode = Mode::Details;
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("password"));
        assert!(!text.contains("synthetic-secret-canary"));
    }

    #[test]
    fn reveal_overlay_shows_value_and_clears() {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = AppState::new(None);
        state.credentials = vec![summary("alpha")];
        state.details = Some(details());
        state.mode = Mode::RevealView;
        state.reveal = Some(RevealState {
            title: "password".to_owned(),
            body: SecretString::new("synthetic-secret-canary"),
            return_to: Mode::Details,
            scroll: 0,
            visible: std::cell::Cell::new(10),
        });
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("synthetic-secret-canary"));

        state.clear_reveal();
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(!text.contains("synthetic-secret-canary"));
    }

    #[test]
    fn reveal_scroll_stops_at_the_last_visible_window() {
        let mut state = AppState::new(None);
        state.mode = Mode::RevealView;
        state.reveal = Some(RevealState {
            title: "long".to_owned(),
            body: SecretString::new("line\n".repeat(20)),
            return_to: Mode::Details,
            scroll: 0,
            visible: std::cell::Cell::new(10),
        });
        // 20 lines with 10 visible rows: the last useful start is 10, not 19.
        super::scroll_reveal_to(&mut state, u16::MAX);
        assert_eq!(state.reveal.as_ref().map(|reveal| reveal.scroll), Some(10));
        super::scroll_reveal(&mut state, -1);
        assert_eq!(state.reveal.as_ref().map(|reveal| reveal.scroll), Some(9));
        super::scroll_reveal(&mut state, 100);
        assert_eq!(state.reveal.as_ref().map(|reveal| reveal.scroll), Some(10));
    }

    #[test]
    fn degraded_terminal_renders_message() {
        let backend = TestBackend::new(30, 8);
        let mut terminal = Terminal::new(backend).unwrap();
        let state = AppState::new(None);
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("Terminal too small"));
    }

    #[test]
    fn minimum_terminal_hides_detail_pane_and_keeps_hints() {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = AppState::new(None);
        let mut wide = summary("wide");
        wide.name = "日本語".to_owned();
        state.credentials = vec![summary("alpha"), wide];
        state.total = 2;
        state.details = Some(details());
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(
            text.contains("Cred"),
            "narrow workspace tab must stay visible"
        );
        assert!(
            !text.contains(" Details "),
            "the detail pane is hidden at the 80-column minimum"
        );
        assert!(text.contains("alpha"), "the list keeps the full region");
        assert!(
            text.contains('日') && text.contains('本') && text.contains('語'),
            "wide user data renders intact"
        );
        assert!(text.contains("j/k move"), "the hint line must stay visible");

        // Enter switches the shared region to the details table; Esc returns.
        state.mode = Mode::Details;
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains(" Details "));
        assert!(text.contains("password"));
    }

    #[test]
    fn minimum_terminal_navigation_keeps_every_destination() {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        let state = AppState::new(None);
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let rows = buffer_rows(&terminal);
        let nav = &rows[0];
        for destination in [
            "7 Dash", "1 All", "3 Notes", "5 Fold", "6 Tags", "4 Use", "S Sec",
        ] {
            assert!(
                nav.contains(destination),
                "the 80-column navigation must keep {destination:?}, got: {nav}"
            );
        }
        assert!(nav.contains("Cred") && nav.contains("Proj"));
    }

    #[test]
    fn help_scrolls_at_the_minimum_terminal_and_keeps_close_visible() {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = AppState::new(None);
        state.mode = Mode::Help;
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let max = state.help_scroll_max.get();
        assert!(
            max > 0,
            "the full key map is taller than 80x24 and must scroll"
        );
        let text = buffer_text(&terminal);
        assert!(
            text.contains("Esc close"),
            "the close hint must stay pinned: {text}"
        );

        super::handle_help_key(&mut state, KeyCode::End);
        assert_eq!(state.help_scroll.get(), max);
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(
            text.contains(&format!("{}/{}", max + 1, max + 1)),
            "the footer must report the scrolled position: {text}"
        );
        assert!(text.contains("Esc close"));
    }

    #[test]
    fn security_view_owns_the_s_key_as_its_return_binding() {
        let mut state = AppState::new(None);
        assert!(!super::security_owns_key(&state, KeyCode::Char('S')));
        state.org.view = View::Security;
        assert!(super::security_owns_key(&state, KeyCode::Char('S')));
        assert!(!super::security_owns_key(&state, KeyCode::Char('s')));
        state.mode = Mode::ConfirmDialog;
        assert!(!super::security_owns_key(&state, KeyCode::Char('S')));
    }

    #[test]
    fn ascii_mode_keeps_chrome_ascii_and_preserves_user_content() {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        // Wide user-authored content: CJK plus an emoji grapheme.
        let user_name = "日本語 🚀";
        let mut state = AppState::new(Some("vault_1".to_owned()));
        let mut wide = summary("wide");
        wide.name = user_name.to_owned();
        state.credentials = vec![summary("alpha"), wide];
        state.total = 2;
        state.details = Some(details());

        // Credentials list.
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        assert_ascii_chrome(&terminal, user_name);
        let text = buffer_rows(&terminal).join("\n");
        assert!(
            text.contains("日本語") && text.contains('🚀'),
            "wide user content must survive the ASCII fallback"
        );

        // Credentials details.
        state.mode = Mode::Details;
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        assert_ascii_chrome(&terminal, user_name);

        // Projects workspace with a filtered list, environment, and variable.
        state.mode = Mode::Normal;
        state.org.view = View::Projects;
        state.projects.filter = "prod".to_owned();
        state.projects.projects = vec![crate::modules::project::ProjectSummary {
            id: "proj_1".to_owned(),
            vault_id: "vault_1".to_owned(),
            name: "platform".to_owned(),
            description: None,
            icon: None,
            color: None,
            default_environment_id: None,
            environment_count: 1,
            variable_count: 1,
            revision: 1,
            created_at: "2024-01-01T00:00:00Z".to_owned(),
            updated_at: "2024-01-02T00:00:00Z".to_owned(),
            last_used_at: None,
        }];
        state.projects.environments = vec![crate::modules::environment::EnvironmentSummary {
            id: "env_1".to_owned(),
            project_id: "proj_1".to_owned(),
            vault_id: "vault_1".to_owned(),
            name: "staging".to_owned(),
            description: None,
            variable_count: 1,
            sensitive_count: 1,
            revision: 1,
            created_at: "2024-01-01T00:00:00Z".to_owned(),
            updated_at: "2024-01-02T00:00:00Z".to_owned(),
            is_default: true,
        }];
        state.projects.variables = vec![crate::modules::environment::EnvironmentVariableDetails {
            id: "var_1".to_owned(),
            name: "DATABASE_URL".to_owned(),
            source_kind: "direct".to_owned(),
            credential_id: None,
            field_key: None,
            sensitive: true,
            description: None,
            required: true,
            revision: 1,
            created_at: "2024-01-01T00:00:00Z".to_owned(),
            updated_at: "2024-01-02T00:00:00Z".to_owned(),
            empty: false,
        }];
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        assert_ascii_chrome(&terminal, user_name);

        // Usage view with one execution row so the `·`-separated detail line
        // is exercised as well.
        state.org.view = View::Usage;
        state.usage.executions = vec![ExecutionRow {
            id: "exec_1".to_owned(),
            project: "platform".to_owned(),
            environments: "staging".to_owned(),
            executable: "deploy".to_owned(),
            status: "succeeded".to_owned(),
            requested_at: "2024-01-01T00:00:00Z".to_owned(),
            duration: "120ms".to_owned(),
            exit: "0".to_owned(),
        }];
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        assert_ascii_chrome(&terminal, user_name);
    }

    #[test]
    fn plain_text_modifiers_reject_command_modifiers() {
        use ratatui::crossterm::event::KeyModifiers;
        assert!(super::plain_text_modifiers(KeyModifiers::NONE));
        assert!(super::plain_text_modifiers(KeyModifiers::SHIFT));
        assert!(!super::plain_text_modifiers(KeyModifiers::CONTROL));
        assert!(!super::plain_text_modifiers(KeyModifiers::ALT));
        assert!(!super::plain_text_modifiers(
            KeyModifiers::CONTROL | KeyModifiers::SHIFT
        ));
        assert!(!super::plain_text_modifiers(KeyModifiers::SUPER));
    }

    #[test]
    fn confirm_dialog_captures_the_originating_mode() {
        use super::super::state::{ConfirmAction, Dialog};
        let mut state = AppState::new(None);
        state.mode = Mode::Normal;
        super::open_confirm(
            &mut state,
            "Duplicate credential",
            vec!["line".to_owned()],
            ConfirmAction::DuplicateCredential,
        );
        let Some(Dialog::Confirm(dialog)) = &state.dialog else {
            panic!("confirm dialog must be open");
        };
        assert!(
            matches!(dialog.return_mode, Mode::Normal),
            "a dialog opened from the list must return to the list"
        );
        assert!(matches!(state.mode, Mode::ConfirmDialog));

        let mut detail_state = AppState::new(None);
        detail_state.mode = Mode::Details;
        super::open_confirm(
            &mut detail_state,
            "Copy field to clipboard",
            vec!["line".to_owned()],
            ConfirmAction::CopyField,
        );
        let Some(Dialog::Confirm(dialog)) = &detail_state.dialog else {
            panic!("confirm dialog must be open");
        };
        assert!(
            matches!(dialog.return_mode, Mode::Details),
            "a dialog opened from details must return to details"
        );
    }

    #[test]
    fn destructive_dialog_titles_escape_control_content() {
        use super::super::state::{Dialog, TextAction};
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = AppState::new(None);
        state.mode = Mode::Details;
        super::open_text_dialog(
            &mut state,
            "Type 'evil\u{1b}[2Jcred' to confirm removal",
            false,
            200,
            TextAction::RemoveConfirmation,
        );
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(
            !text.contains('\u{1b}'),
            "raw control characters must never reach the terminal buffer"
        );
        assert!(
            text.contains("evil\\u001b[2Jcred"),
            "control input must render in visibly escaped form, got: {text}"
        );
        let Some(Dialog::Text(dialog)) = &state.dialog else {
            panic!("text dialog must be open");
        };
        assert!(matches!(dialog.return_mode, Mode::Details));
    }

    #[test]
    fn duplicate_confirmation_flow_states_are_explicit() {
        use super::super::state::{ConfirmAction, Dialog};
        // The duplicate flow is a two-step explicit authorization chain: the
        // operator confirms the copy, then independently supplies the new
        // name. Both steps are visible dialogs rather than silent actions.
        let mut state = AppState::new(None);
        state.credentials = vec![summary("alpha")];
        state.mode = Mode::Normal;
        super::open_confirm(
            &mut state,
            "Duplicate credential",
            vec!["Copy every stored field value into a new credential?".to_owned()],
            ConfirmAction::DuplicateCredential,
        );
        let Some(Dialog::Confirm(dialog)) = state.dialog.take() else {
            panic!("confirm dialog must be open");
        };
        assert!(matches!(dialog.action, ConfirmAction::DuplicateCredential));
        assert!(
            dialog
                .lines
                .iter()
                .any(|line| line.contains("Copy every stored field value")),
            "the dialog must state the consequence being authorized"
        );
        // Approving the confirmation advances to the independent naming step.
        super::open_text_dialog(
            &mut state,
            "Duplicate credential — new name",
            false,
            200,
            super::super::state::TextAction::DuplicateName,
        );
        let Some(Dialog::Text(text)) = &state.dialog else {
            panic!("naming dialog must follow the confirmation");
        };
        assert!(!text.masked, "the new credential name is not a secret");
    }

    fn details_with_custom() -> CredentialDetails {
        let mut details = details();
        details
            .fields
            .push(field_with_origin("org_id", false, FieldOrigin::Custom));
        details
    }

    fn state_with_details() -> AppState {
        let mut state = AppState::new(None);
        state.credentials = vec![summary("alpha")];
        state.total = 1;
        state.details = Some(details_with_custom());
        state.mode = Mode::Details;
        state
    }

    #[test]
    fn normal_mode_keys_map_to_expected_actions() {
        use super::normal_action_for_key as map;
        assert_eq!(map(KeyCode::Char('q')), Some(TuiAction::Quit));
        assert_eq!(map(KeyCode::Char('L')), Some(TuiAction::LockAndExit));
        assert_eq!(map(KeyCode::Char('?')), Some(TuiAction::ShowHelp));
        assert_eq!(map(KeyCode::Char('/')), Some(TuiAction::StartSearch));
        assert_eq!(map(KeyCode::Char('R')), Some(TuiAction::RefreshList));
        assert_eq!(map(KeyCode::Char('n')), Some(TuiAction::CreateCredential));
        assert_eq!(map(KeyCode::Char('m')), Some(TuiAction::RenameCredential));
        assert_eq!(map(KeyCode::Char('i')), Some(TuiAction::EditDescription));
        assert_eq!(
            map(KeyCode::Char('d')),
            Some(TuiAction::DuplicateCredential)
        );
        assert_eq!(map(KeyCode::Char('D')), Some(TuiAction::RemoveCredential));
        assert_eq!(map(KeyCode::Delete), Some(TuiAction::RemoveCredential));
        assert_eq!(map(KeyCode::Char('[')), Some(TuiAction::PrevPage));
        assert_eq!(map(KeyCode::PageUp), Some(TuiAction::PrevPage));
        assert_eq!(map(KeyCode::Char(']')), Some(TuiAction::NextPage));
        assert_eq!(map(KeyCode::PageDown), Some(TuiAction::NextPage));
        // Navigation keys are not actions; they are handled inline.
        assert_eq!(map(KeyCode::Char('j')), None);
        assert_eq!(map(KeyCode::Enter), None);
        assert_eq!(map(KeyCode::Char(':')), None);
    }

    #[test]
    fn g_and_shift_g_are_navigation_and_folder_ops_have_distinct_keys() {
        use super::normal_action_for_key as map;
        assert_eq!(
            map(KeyCode::Char('g')),
            None,
            "g must stay first-item navigation"
        );
        assert_eq!(
            map(KeyCode::Char('G')),
            None,
            "G must stay last-item navigation"
        );
        assert_eq!(
            map(KeyCode::Char('E')),
            Some(TuiAction::EditFolderDescription)
        );
        assert_eq!(map(KeyCode::Char('B')), Some(TuiAction::MoveFolder));
    }

    #[test]
    fn details_mode_keys_map_to_expected_actions() {
        use super::details_action_for_key as map;
        assert_eq!(map(KeyCode::Char('q')), Some(TuiAction::Quit));
        assert_eq!(map(KeyCode::Char('?')), Some(TuiAction::ShowHelp));
        assert_eq!(map(KeyCode::Char('m')), Some(TuiAction::RenameCredential));
        assert_eq!(map(KeyCode::Char('i')), Some(TuiAction::EditDescription));
        assert_eq!(map(KeyCode::Char('e')), Some(TuiAction::EditFieldValue));
        assert_eq!(map(KeyCode::Char('x')), Some(TuiAction::ClearFieldValue));
        assert_eq!(map(KeyCode::Char('a')), Some(TuiAction::AddCustomField));
        assert_eq!(map(KeyCode::Char('l')), Some(TuiAction::RelabelField));
        assert_eq!(map(KeyCode::Char('r')), Some(TuiAction::RevealField));
        assert_eq!(map(KeyCode::Char('c')), Some(TuiAction::CopyField));
        assert_eq!(map(KeyCode::Char('[')), Some(TuiAction::PrevPage));
        assert_eq!(map(KeyCode::Char(']')), Some(TuiAction::NextPage));
        assert_eq!(map(KeyCode::Char('j')), None);
        assert_eq!(map(KeyCode::Esc), None);
    }

    #[test]
    fn security_mode_keys_map_to_expected_actions() {
        use super::security_action_for_key as map;
        assert_eq!(map(KeyCode::Char('q')), Some(TuiAction::Quit));
        assert_eq!(map(KeyCode::Char('L')), Some(TuiAction::LockAndExit));
        assert_eq!(map(KeyCode::Char('?')), Some(TuiAction::ShowHelp));
        assert_eq!(map(KeyCode::Char('R')), Some(TuiAction::RefreshSecurity));
        assert_eq!(map(KeyCode::Char('v')), Some(TuiAction::VerifyIntegrity));
        assert_eq!(map(KeyCode::Char('V')), Some(TuiAction::VerifyKeyFile));
        assert_eq!(
            map(KeyCode::Char('c')),
            Some(TuiAction::ChangeKeyPassphrase)
        );
        assert_eq!(map(KeyCode::Char('p')), Some(TuiAction::CopyProtectedKey));
        assert_eq!(map(KeyCode::Char('s')), Some(TuiAction::CreateShareKey));
        assert_eq!(map(KeyCode::Char('b')), Some(TuiAction::CloseSecurityView));
        assert_eq!(map(KeyCode::Char('S')), Some(TuiAction::CloseSecurityView));
        assert_eq!(map(KeyCode::Char('j')), None);
        assert_eq!(map(KeyCode::Esc), None);
    }

    #[test]
    fn key_flow_prompts_mask_secrets_and_bound_paths() {
        let (title, masked, bound, action) =
            super::key_flow_prompt(KeyFlowKind::CopyProtectedKey, KeyFlowStep::DestinationPath);
        assert_eq!(title, "Protected destination key-file path");
        assert!(!masked);
        assert_eq!(bound, super::MAX_KEY_PATH_CHARS);
        assert_eq!(action, TextAction::KeyFlowDestinationPath);

        for kind in [
            KeyFlowKind::VerifyKeyFile,
            KeyFlowKind::VerifyIntegrity,
            KeyFlowKind::ChangePassphrase,
            KeyFlowKind::CopyProtectedKey,
            KeyFlowKind::CreateShareKey,
        ] {
            let (_, masked, _, _) = super::key_flow_prompt(kind, KeyFlowStep::CurrentPassphrase);
            assert!(masked, "{kind:?} passphrase prompts must be masked");
        }
    }

    #[test]
    fn key_flow_dialogs_capture_mode_and_masking() {
        let mut state = AppState::new(None);
        super::start_key_flow(
            &mut state,
            KeyFlowKind::VerifyKeyFile,
            KeyFlowStep::CurrentPassphrase,
        );
        let Some(Dialog::Text(dialog)) = &state.dialog else {
            panic!("verify flow must open a text dialog");
        };
        assert_eq!(state.mode, Mode::ConfirmDialog);
        assert!(dialog.masked);
        assert_eq!(dialog.action, TextAction::KeyFlowCurrentPassphrase);
        assert!(state.security.flow.is_some());

        let mut state = AppState::new(None);
        super::start_key_flow(
            &mut state,
            KeyFlowKind::CreateShareKey,
            KeyFlowStep::DestinationPath,
        );
        let Some(Dialog::Text(dialog)) = &state.dialog else {
            panic!("share flow must open a destination dialog");
        };
        assert!(!dialog.masked);
        assert_eq!(dialog.action, TextAction::KeyFlowDestinationPath);
    }

    #[test]
    fn every_palette_action_is_reachable_from_a_keybinding() {
        // The palette must never be the only path to an action: every row
        // dispatches a `TuiAction` that at least one real keybinding in the
        // normal, details, notes, or security focus also produces, so palette
        // dispatch can never diverge into a palette-only fake action.
        let candidates: Vec<KeyCode> = ('a'..='z')
            .chain('A'..='Z')
            .chain('1'..='7')
            .chain(['/', '?', '[', ']'])
            .map(KeyCode::Char)
            .chain([KeyCode::Delete, KeyCode::PageUp, KeyCode::PageDown])
            .collect();
        let mut reachable = Vec::new();
        for code in candidates {
            if let KeyCode::Char(character) = code
                && let Some(action) = super::mode_action_for_key(KeyCode::Char(character))
            {
                reachable.push(action);
            }
            if let Some(action) = super::normal_action_for_key(code) {
                reachable.push(action);
            }
            if let Some(action) = super::details_action_for_key(code) {
                reachable.push(action);
            }
            if let Some(action) = super::notes_action_for_key(code) {
                reachable.push(action);
            }
            if let Some(action) = super::security_action_for_key(code) {
                reachable.push(action);
            }
        }
        for entry in PALETTE_ENTRIES {
            assert!(
                reachable.contains(&entry.action),
                "palette row '{}' ({:?}) must share a keybinding action path",
                entry.title,
                entry.action
            );
            // A single-character hint is a promise about the shortcut. If the
            // key was rebound (for example `g`/`G` became list navigation),
            // the palette row must be updated with it.
            let mut hint_chars = entry.key_hint.chars();
            if let (Some(hint), None) = (hint_chars.next(), hint_chars.next()) {
                let code = KeyCode::Char(hint);
                let bound = [
                    match code {
                        KeyCode::Char(character) => {
                            super::mode_action_for_key(KeyCode::Char(character))
                        }
                        _ => None,
                    },
                    super::normal_action_for_key(code),
                    super::details_action_for_key(code),
                    super::notes_action_for_key(code),
                    super::security_action_for_key(code),
                ]
                .into_iter()
                .flatten()
                .any(|action| action == entry.action);
                assert!(
                    bound,
                    "palette row '{}' advertises '{}' but no mode binds it to {:?}",
                    entry.title, entry.key_hint, entry.action
                );
            }
        }
    }

    #[test]
    fn text_input_rejects_modified_and_control_characters() {
        let mut buffer = String::new();
        let plain = KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE);
        assert!(super::text_input_char(&mut buffer, plain, 16));
        assert_eq!(buffer, "a");

        for modifiers in [
            KeyModifiers::CONTROL,
            KeyModifiers::ALT,
            KeyModifiers::SUPER,
            KeyModifiers::CONTROL | KeyModifiers::SHIFT,
        ] {
            let before = buffer.len();
            let modified = KeyEvent::new(KeyCode::Char('x'), modifiers);
            assert!(
                !super::text_input_char(&mut buffer, modified, 16),
                "modified input must not enter text buffers"
            );
            assert_eq!(buffer.len(), before);
        }

        // Shift alone is plain text (capital letters); control characters are
        // rejected by the bounded input rule itself.
        let shift = KeyEvent::new(KeyCode::Char('B'), KeyModifiers::SHIFT);
        assert!(super::text_input_char(&mut buffer, shift, 16));
        assert_eq!(buffer, "aB");
        let control = KeyEvent::new(KeyCode::Char('\u{7}'), KeyModifiers::NONE);
        assert!(
            !super::text_input_char(&mut buffer, control, 16),
            "control characters are rejected even without command modifiers"
        );
        assert_eq!(buffer, "aB", "control characters never enter the buffer");

        // Input past the bound is dropped rather than silently truncated.
        let mut full = "abcd".to_owned();
        let extra = KeyEvent::new(KeyCode::Char('e'), KeyModifiers::NONE);
        assert!(!super::text_input_char(&mut full, extra, 4));
        assert_eq!(full, "abcd");
    }

    #[test]
    fn relabel_dialog_opens_only_for_custom_fields() {
        let mut state = state_with_details();
        // Field index 2 is the inline custom field in the synthetic details.
        state.field_index = 2;
        super::start_relabel_field(&mut state);
        let Some(Dialog::Text(dialog)) = &state.dialog else {
            panic!("custom field must open the relabel dialog");
        };
        assert!(matches!(dialog.action, TextAction::RelabelField));
        assert!(!dialog.masked, "a field label is not secret input");
        assert!(
            dialog.title.contains("org_id"),
            "the dialog identifies the stable key being relabeled"
        );
        assert!(!state.status_is_error);
    }

    #[test]
    fn relabel_template_field_surfaces_unsupported_status_without_dialog() {
        let mut state = state_with_details();
        // Field index 0 is a template-owned field in the synthetic details.
        state.field_index = 0;
        super::start_relabel_field(&mut state);
        assert!(
            state.dialog.is_none(),
            "template fields must never open the relabel dialog"
        );
        assert!(state.status_is_error);
        assert!(
            state.status.contains("template schema"),
            "the unsupported status must name the cause, got: {}",
            state.status
        );
        assert!(
            state.status.contains("password"),
            "the status identifies the stable key, got: {}",
            state.status
        );
    }

    #[test]
    fn rename_requires_loaded_details_for_the_revision() {
        let mut state = AppState::new(None);
        state.credentials = vec![summary("alpha")];
        state.mode = Mode::Normal;
        super::start_rename(&mut state);
        assert!(state.dialog.is_none());
        assert!(state.status_is_error);

        state.details = Some(details());
        super::start_rename(&mut state);
        let Some(Dialog::Text(dialog)) = &state.dialog else {
            panic!("rename dialog must open once details carry the revision");
        };
        assert!(matches!(dialog.action, TextAction::RenameCredential));
        assert!(dialog.title.contains("alpha"));
        assert!(!dialog.masked);
    }

    #[test]
    fn description_dialog_prefills_non_secret_metadata() {
        let mut state = state_with_details();
        super::start_edit_description(&mut state);
        let Some(Dialog::Text(dialog)) = &state.dialog else {
            panic!("description dialog must open");
        };
        assert!(matches!(dialog.action, TextAction::EditDescription));
        assert_eq!(
            dialog.buffer.as_str(),
            "synthetic login",
            "the existing non-secret description is prefilled for editing"
        );
        assert!(!dialog.masked);
    }

    #[test]
    fn palette_overlay_renders_filtered_rows() {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = state_with_details();
        state.palette = Some(PaletteState {
            query: "rename".to_owned(),
            index: 0,
            return_mode: Mode::Details,
        });
        state.mode = Mode::Palette;
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("Command palette"));
        assert!(
            text.contains("Rename credential"),
            "the filtered rename row must render, got: {text}"
        );
        assert!(
            !text.contains("Duplicate credential"),
            "non-matching rows must not render, got: {text}"
        );
    }

    #[test]
    fn palette_overlay_sanitizes_query_echo() {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = state_with_details();
        // Control content is normally rejected at input time; a hostile value
        // is injected directly into the state here to prove the render path
        // is independently safe.
        state.palette = Some(PaletteState {
            query: "ren\u{1b}[2Jam".to_owned(),
            index: 0,
            return_mode: Mode::Details,
        });
        state.mode = Mode::Palette;
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(
            !text.contains('\u{1b}'),
            "raw control characters must never reach the terminal buffer"
        );
        assert!(
            text.contains("ren\\u001b[2Jam"),
            "control input must render in visibly escaped form, got: {text}"
        );
    }

    #[test]
    fn palette_empty_filter_state_is_explicit() {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = state_with_details();
        state.palette = Some(PaletteState {
            query: "zzzz-no-such-action".to_owned(),
            index: 0,
            return_mode: Mode::Details,
        });
        state.mode = Mode::Palette;
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("No matching actions."));
    }

    #[test]
    fn header_renders_page_range_and_lock_state() {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = state_with_details();
        state.total = 250;
        state.offset = 100;
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(
            text.contains("101-101 of 250"),
            "list title must render the offset-aware range, got: {text}"
        );
        assert!(text.contains("page 2/3"));
        assert!(
            text.contains("vault default") && text.contains("L lock"),
            "the header must keep the active-vault and lock indicator, got: {text}"
        );
        assert!(
            text.contains("[ Credentials ]") && text.contains("All"),
            "the header must show the workspace switcher and contextual nav, got: {text}"
        );
        let rows = buffer_rows(&terminal);
        assert!(
            rows[1].starts_with('╭') || rows[1].starts_with('+'),
            "navigation must occupy one row, not a second mode row: {rows:?}"
        );
    }

    #[test]
    fn security_disclosure_hides_crypto_until_requested() {
        use crate::modules::key::KeyStatus;
        use crate::modules::security::{CryptoInformation, SecurityInspection, SecurityStatus};

        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = AppState::new(Some("vault_1".to_owned()));
        state.org.view = View::Security;
        state.security.inspection = Some(SecurityInspection {
            status: SecurityStatus {
                crypto: CryptoInformation {
                    authenticated_encryption: "xchacha20-poly1305-ietf",
                    key_derivation: "argon2id",
                    purpose_derivation: "hkdf-sha256",
                    revision_authentication: "hmac-sha256",
                    integrity_digest: "sha256",
                    randomness: "operating-system-csprng",
                    key_bytes: 32,
                    nonce_bytes: 24,
                    authentication_tag_bytes: 16,
                    argon2id_salt_bytes: 16,
                    hkdf_salt_bytes: 32,
                    argon2id_memory_kib_range: (65_536, 262_144),
                    argon2id_passes_range: (2, 4),
                    argon2id_parallelism_range: (1, 4),
                    maximum_envelope_ciphertext_bytes: 1_048_576,
                    database_envelope_format: "kavrix-database-envelope-v1",
                    owner_key_file_versions: [1, 2],
                    revision_anchor_format_version: 1,
                },
                key: KeyStatus {
                    profile_id: "default".to_owned(),
                    key_file: "owner.key".to_owned(),
                    file_exists: true,
                    file_protected: true,
                    format_version: Some(2),
                    database_id: Some("database_1".to_owned()),
                    key_slot_id: Some("slot_1".to_owned()),
                    database_binding_matches_profile: Some(true),
                    kdf_memory_kib: Some(65_536),
                    kdf_passes: Some(3),
                    kdf_parallelism: Some(1),
                    kdf_parameters_supported: true,
                    armor_valid: true,
                    anchor_file: "anchor.json".to_owned(),
                    anchor_exists: true,
                    anchor_protected: true,
                    authentication: "not-authenticated",
                    warnings: vec!["verification has not run".to_owned()],
                },
                integrity_verification: "not-run",
                warnings: vec!["verification has not run".to_owned()],
            },
            vault_isolation: "vault root keys are independently generated",
            key_hierarchy: "owner key unwraps database root key",
            inspection_authenticated: false,
        });

        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("Protection status"));
        assert!(text.contains("Profile binding: matches"));
        assert!(text.contains("not run; press v to verify"));
        assert!(!text.contains("Argon2id bounds"));

        state.security.details_expanded = true;
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(
            text.contains("Technical details") && text.contains("cryptographic suite"),
            "the technical disclosure must render its crypto section: {text}"
        );
        assert!(text.contains("Argon2id bounds"));
    }

    #[test]
    fn tags_view_renders_inventory_and_keeps_nav_context() {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = state_with_details();
        state.mode = Mode::Normal;
        state.org.view = super::View::Tags;
        state.org.tags = vec![crate::modules::credential::tags::TagDetails {
            id: "tag_1".to_owned(),
            name: "production".to_owned(),
            normalized_name: "production".to_owned(),
            color: None,
            usage_count: 3,
            note_usage_count: 1,
            revision: 2,
            created_at: "2024-01-01T00:00:00Z".to_owned(),
            updated_at: "2024-01-02T00:00:00Z".to_owned(),
        }];
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("> Tags"), "tags pane must be titled: {text}");
        assert!(text.contains("production"));
        assert!(
            text.contains("Enter filter"),
            "the hint line must describe the tags context: {text}"
        );
        assert!(
            text.contains("> 6 Tags"),
            "the contextual nav must mark Tags active: {text}"
        );
        assert!(
            text.contains("1 All") && text.contains("3 Notes"),
            "the credentials nav must remain visible in the tags workspace: {text}"
        );
    }

    #[test]
    fn type_picker_chain_restores_the_originating_mode() {
        // The add-custom-field chain is key dialog → label dialog → type
        // picker → value dialog. Every step must return to the mode the
        // chain was started from, not the fallback normal mode.
        let mut state = state_with_details();
        assert!(matches!(state.mode, Mode::Details));
        let picker = TypePicker {
            index: CredentialFieldType::ALL
                .iter()
                .position(|field_type| field_type.inherently_sensitive())
                .expect("a sensitive field type"),
            return_mode: Mode::Details,
        };
        super::handle_type_picker_key(
            &mut state,
            picker,
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
        );
        let Some(Dialog::Text(dialog)) = &state.dialog else {
            panic!("accepting the type picker must open the chained value dialog");
        };
        assert!(
            matches!(dialog.return_mode, Mode::Details),
            "the value dialog must return to details, got {:?}",
            dialog.return_mode
        );
        assert!(matches!(dialog.action, TextAction::AddFieldValue));
        assert!(
            dialog.masked,
            "the first field type is inherently sensitive, so the value input is masked"
        );

        // Cancelling the picker restores the originating mode as well.
        let mut state = state_with_details();
        let picker = TypePicker {
            index: 0,
            return_mode: Mode::Details,
        };
        super::handle_type_picker_key(
            &mut state,
            picker,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
        );
        assert!(matches!(state.mode, Mode::Details));
        assert!(state.dialog.is_none());
    }

    #[test]
    fn palette_dispatch_restores_origin_mode_before_acting() {
        // A palette row that opens a follow-up dialog must capture the mode
        // the palette was opened from, so cancelling the dialog returns to
        // the originating focus rather than a palette-internal state.
        let mut state = state_with_details();
        state.palette = Some(PaletteState {
            query: "relabel".to_owned(),
            index: 0,
            return_mode: Mode::Details,
        });
        state.mode = Mode::Palette;
        state.field_index = state
            .details
            .as_ref()
            .map_or(0, |details| details.fields.len().saturating_sub(1));
        // The relabel action is the representative dialog-opening row; the
        // dispatch path is shared by every row.
        let palette = state.palette.take().expect("palette");
        let action = super::resolve_palette_enter(&mut state, &palette)
            .expect("relabel palette row must resolve");
        assert!(matches!(action, TuiAction::RelabelField));
        super::start_relabel_field(&mut state);
        let Some(Dialog::Text(dialog)) = &state.dialog else {
            panic!("dispatching the relabel row must open its text dialog");
        };
        assert!(
            matches!(dialog.return_mode, Mode::Details),
            "the dialog must return to the palette's origin mode, got {:?}",
            dialog.return_mode
        );
    }

    fn note_editor() -> NoteEditor {
        NoteEditor::for_create(
            "New note: test".to_owned(),
            "test".to_owned(),
            None,
            Mode::Normal,
        )
    }

    #[test]
    fn note_editor_ctrl_s_and_ctrl_enter_save() {
        let mut state = AppState::new(None);
        let mut editor = note_editor();
        for code in [KeyCode::Char('s'), KeyCode::Enter] {
            let action = super::note_editor_key(
                &mut editor,
                KeyEvent::new(code, KeyModifiers::CONTROL),
                &mut state,
            );
            assert!(
                matches!(action, super::NoteEditorAction::Save),
                "ctrl+{code:?} must save"
            );
        }
    }

    #[test]
    fn note_editor_escape_closes_clean_editor_immediately() {
        let mut state = AppState::new(None);
        let mut editor = note_editor();
        let action = super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
            &mut state,
        );
        assert!(matches!(action, super::NoteEditorAction::Close));
    }

    #[test]
    fn note_editor_dirty_escape_requires_second_explicit_press() {
        let mut state = AppState::new(None);
        let mut editor = note_editor();
        editor.editor.insert_char('x');
        let first = super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
            &mut state,
        );
        assert!(matches!(first, super::NoteEditorAction::Continue));
        assert!(editor.discard_armed());
        let second = super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
            &mut state,
        );
        assert!(matches!(second, super::NoteEditorAction::Close));
    }

    #[test]
    fn note_editor_continuing_to_work_disarms_discard_warning() {
        let mut state = AppState::new(None);
        let mut editor = note_editor();
        editor.editor.insert_char('x');
        super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
            &mut state,
        );
        assert!(editor.discard_armed());
        super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE),
            &mut state,
        );
        assert!(!editor.discard_armed());
        // The stale armed state must not carry over: Esc re-arms instead of closing.
        let action = super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE),
            &mut state,
        );
        assert!(matches!(action, super::NoteEditorAction::Continue));
    }

    #[test]
    fn note_editor_format_toggle_persists_through_state_and_marks_dirty() {
        let mut state = AppState::new(None);
        let mut editor = note_editor();
        assert_eq!(editor.format(), NoteFormat::Plain);
        assert!(!editor.has_unsaved_changes());
        super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Char('t'), KeyModifiers::CONTROL),
            &mut state,
        );
        assert_eq!(editor.format(), NoteFormat::Markdown);
        assert!(editor.format_changed());
        assert!(
            editor.has_unsaved_changes(),
            "a format-only change must count as an unsaved change"
        );
        // Toggling back returns to a clean state.
        super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Char('t'), KeyModifiers::CONTROL),
            &mut state,
        );
        assert!(!editor.has_unsaved_changes());
    }

    #[test]
    fn note_editor_undo_redo_keys_round_trip() {
        let mut state = AppState::new(None);
        let mut editor = note_editor();
        for character in ['a', 'b'] {
            super::note_editor_key(
                &mut editor,
                KeyEvent::new(KeyCode::Char(character), KeyModifiers::NONE),
                &mut state,
            );
        }
        assert_eq!(editor.editor.content(), "ab");
        super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Char('z'), KeyModifiers::CONTROL),
            &mut state,
        );
        assert_eq!(editor.editor.content(), "");
        super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Char('y'), KeyModifiers::CONTROL),
            &mut state,
        );
        assert_eq!(editor.editor.content(), "ab");
    }

    #[test]
    fn note_editor_shift_arrows_extend_selection_and_typing_replaces() {
        let mut state = AppState::new(None);
        let mut editor = note_editor();
        editor.editor.insert_paste("abcdef");
        editor.editor.move_document_start(false);
        for _ in 0..3 {
            super::note_editor_key(
                &mut editor,
                KeyEvent::new(KeyCode::Right, KeyModifiers::SHIFT),
                &mut state,
            );
        }
        assert_eq!(editor.editor.selection_range(), Some((0, 3)));
        super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Char('X'), KeyModifiers::NONE),
            &mut state,
        );
        assert_eq!(editor.editor.content(), "Xdef");
        assert_eq!(editor.editor.selection_range(), None);
    }

    #[test]
    fn note_editor_ctrl_arrows_move_by_word_and_ctrl_home_end_by_document() {
        let mut state = AppState::new(None);
        let mut editor = note_editor();
        editor.editor.insert_paste("one two\nthree");
        editor.editor.move_document_start(false);
        super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Right, KeyModifiers::CONTROL),
            &mut state,
        );
        assert_eq!(editor.editor.logical_cursor_position().1, 4);
        super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::End, KeyModifiers::CONTROL),
            &mut state,
        );
        let (line, _) = editor.editor.logical_cursor_position();
        assert_eq!(line, 1);
        super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Home, KeyModifiers::CONTROL),
            &mut state,
        );
        assert_eq!(editor.editor.logical_cursor_position(), (0, 0));
    }

    #[test]
    fn note_editor_preview_toggle_and_scroll_keys() {
        let mut state = AppState::new(None);
        let mut editor = note_editor();
        super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL),
            &mut state,
        );
        assert!(editor.is_preview());
        super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Down, KeyModifiers::NONE),
            &mut state,
        );
        assert_eq!(editor.preview_scroll(), 1);
        super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Up, KeyModifiers::NONE),
            &mut state,
        );
        assert_eq!(editor.preview_scroll(), 0);
        // Typing must not edit the buffer while previewing.
        super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Char('x'), KeyModifiers::NONE),
            &mut state,
        );
        assert_eq!(editor.editor.content(), "");
        super::note_editor_key(
            &mut editor,
            KeyEvent::new(KeyCode::Char('p'), KeyModifiers::CONTROL),
            &mut state,
        );
        assert!(!editor.is_preview());
    }

    #[test]
    fn note_editor_debug_output_never_contains_content() {
        let mut editor = note_editor();
        editor.editor.insert_paste("synthetic-note-canary-7x9");
        let rendered = format!("{editor:?}");
        assert!(!rendered.contains("synthetic-note-canary-7x9"));
        assert!(rendered.contains("<redacted>"));
    }

    #[test]
    fn paste_handler_sanitizes_and_inserts_as_one_undo_unit() {
        let mut state = AppState::new(None);
        state.dialog = Some(Dialog::NoteEditor(Box::new(note_editor())));
        state.mode = Mode::ConfirmDialog;
        super::handle_editor_paste(&mut state, "a\u{1b}b\r\nc".to_owned());
        let Some(Dialog::NoteEditor(editor)) = &state.dialog else {
            panic!("editor dialog must remain open");
        };
        assert_eq!(editor.editor.content(), "ab\nc");
        assert!(editor.has_unsaved_changes());
    }

    #[test]
    fn paste_handler_ignores_non_editor_dialogs() {
        let mut state = AppState::new(None);
        super::handle_editor_paste(&mut state, "payload".to_owned());
        assert!(state.dialog.is_none());
    }

    #[test]
    fn editor_render_positions_terminal_cursor_and_renders_content() {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = AppState::new(None);
        let mut editor = note_editor();
        editor.editor.insert_paste("hello world");
        state.dialog = Some(Dialog::NoteEditor(Box::new(editor)));
        state.mode = Mode::ConfirmDialog;
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("hello world"));
        // The cursor starts after the last inserted character (end of buffer),
        // inside the editor overlay rather than at the terminal origin.
        let position = terminal
            .backend_mut()
            .get_cursor_position()
            .expect("the editor must position the real terminal cursor");
        assert!(position.x > 0 && position.y > 0);
    }

    #[test]
    fn editor_render_shows_dirty_marker_format_and_hints() {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = AppState::new(None);
        let mut editor = note_editor();
        editor.editor.insert_paste("content");
        editor.toggle_format();
        state.dialog = Some(Dialog::NoteEditor(Box::new(editor)));
        state.mode = Mode::ConfirmDialog;
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(
            text.contains("markdown"),
            "format must appear in the chrome"
        );
        assert!(
            text.contains('*') && !text.contains('●'),
            "the dirty marker must appear as ASCII in --ascii chrome"
        );
        assert!(text.contains("Ctrl+S save"));
        assert!(text.contains("Ln 1, Col 8"));
    }

    #[test]
    fn editor_render_warns_on_armed_discard() {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = AppState::new(None);
        let mut editor = note_editor();
        editor.editor.insert_paste("content");
        editor.arm_discard();
        state.dialog = Some(Dialog::NoteEditor(Box::new(editor)));
        state.mode = Mode::ConfirmDialog;
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("press Esc again to discard"));
    }

    #[test]
    fn markdown_preview_suppresses_markers_and_renders_content() {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = AppState::new(None);
        let mut editor = note_editor();
        editor
            .editor
            .insert_paste("# Title\n\nbody **bold** `code`\n");
        editor.toggle_preview();
        state.dialog = Some(Dialog::NoteEditor(Box::new(editor)));
        state.mode = Mode::ConfirmDialog;
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(text.contains("Title"), "heading content must render");
        assert!(text.contains("bold"), "emphasized content must render");
        assert!(text.contains("code"), "code span content must render");
        assert!(
            !text.contains("**"),
            "emphasis markers must be suppressed in preview"
        );
        assert!(
            !text.contains("# Title"),
            "heading marker must be suppressed in preview"
        );
        assert!(text.contains("Ctrl+P back to edit"));
    }

    #[test]
    fn markdown_preview_never_emits_raw_control_sequences() {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = AppState::new(None);
        let mut editor = note_editor();
        // Legacy/hostile content carrying an escape byte must be inert in
        // preview output.
        editor.editor.insert_paste("before\u{1b}[2k-after");
        editor.toggle_preview();
        state.dialog = Some(Dialog::NoteEditor(Box::new(editor)));
        state.mode = Mode::ConfirmDialog;
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(!text.contains('\u{1b}'));
    }

    #[test]
    fn editor_selection_renders_with_highlight() {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = AppState::new(None);
        let mut editor = note_editor();
        editor.editor.insert_paste("abcdef");
        editor.editor.move_document_start(false);
        for _ in 0..2 {
            editor.editor.move_right(true);
        }
        state.dialog = Some(Dialog::NoteEditor(Box::new(editor)));
        state.mode = Mode::ConfirmDialog;
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        // Locate the selected grapheme cells and verify they carry the
        // reversed selection style.
        let buffer = terminal.backend().buffer();
        let has_reversed = buffer.content().iter().any(|cell| {
            cell.modifier.contains(ratatui::style::Modifier::REVERSED) && cell.symbol() == "a"
        });
        assert!(has_reversed, "selected grapheme must render reversed");
    }

    #[test]
    fn workspace_switch_preserves_mode_local_navigation() {
        let mut state = AppState::new(None);
        state.credentials = vec![summary("alpha"), summary("beta")];
        state.selected = 1;
        state.projects.project_selected = 3;
        assert!(super::apply_workspace_switch(
            &mut state,
            super::View::Projects
        ));
        assert_eq!(state.org.view, super::View::Projects);
        // Both sides keep their own selection; switching is not a reset.
        assert_eq!(state.selected, 1);
        assert_eq!(state.projects.project_selected, 3);
        assert!(super::apply_workspace_switch(
            &mut state,
            super::View::Credentials
        ));
        assert_eq!(state.selected, 1);
        assert_eq!(state.projects.project_selected, 3);
    }

    #[test]
    fn workspace_switch_clears_revealed_plaintext_and_staged_buffers() {
        let mut state = AppState::new(None);
        state.reveal = Some(RevealState {
            title: "field".to_owned(),
            body: SecretString::new("revealed-canary".to_owned()),
            return_to: Mode::Details,
            scroll: 0,
            visible: std::cell::Cell::new(10),
        });
        state.projects.pending_dotenv = Some(zeroize::Zeroizing::new(b"TOKEN=canary".to_vec()));
        assert!(super::apply_workspace_switch(
            &mut state,
            super::View::Projects
        ));
        assert!(state.reveal.is_none());
        assert!(state.projects.pending_dotenv.is_none());
    }

    #[test]
    fn workspace_switch_refuses_dirty_note_editor() {
        let mut state = AppState::new(None);
        let mut editor = note_editor();
        editor.editor.insert_paste("unsaved");
        state.dialog = Some(Dialog::NoteEditor(Box::new(editor)));
        state.mode = Mode::ConfirmDialog;
        assert!(!super::apply_workspace_switch(
            &mut state,
            super::View::Projects
        ));
        assert_eq!(state.org.view, super::View::Credentials);
        assert!(state.dialog.is_some());
        assert!(state.status_is_error);
    }

    #[test]
    fn projects_and_usage_views_render_mode_bar_and_sanitize_reports() {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut state = AppState::new(None);
        state.org.view = super::View::Projects;
        state.projects.report_title = "Import preview".to_owned();
        state.projects.report_lines = vec!["before\u{1b}[2Jafter".to_owned()];
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(!text.contains('\u{1b}'), "report content must be sanitized");
        assert!(text.contains("Credentials"), "mode bar must be visible");
        assert!(text.contains("Projects"), "mode bar must offer projects");

        state.projects.report_lines.clear();
        state.org.view = super::View::Usage;
        terminal
            .draw(|frame| super::super::screens::render(frame, &state, theme()))
            .unwrap();
        let text = buffer_text(&terminal);
        assert!(
            text.contains("Usage"),
            "usage view must render its tab strip"
        );
        assert!(text.contains("Executions"));
        assert!(text.contains("No executions recorded."));
    }
}
