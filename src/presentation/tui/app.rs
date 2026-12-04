//! TUI application loop. Centralizes input handling and dispatches every
//! mutation through the shared `CredentialService`; no business rules here.

use std::io::Stdout;
use std::time::{Duration, Instant};

use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use zeroize::Zeroizing;

use crate::modules::credential::domain::{
    CredentialError, CredentialFieldType, CredentialSort, EnvironmentMapEntryInput,
    EnvironmentMapValueInput, FieldValueInput, MaskedUpdate, SortDirection, TagMatch,
    ValidationConstraints,
};
use crate::modules::credential::service::{
    AddFieldRequest, CopyFieldRequest, CreateCredentialRequest, CredentialListPage,
    CredentialReference, CredentialService, CustomFieldInput, DuplicateCredentialRequest,
    ListCredentialsRequest, RemoveCredentialRequest, RenameCredentialRequest, RevealFieldRequest,
    RevealedFieldValue, TemplateValueInput, UpdateCredentialRequest, UpdateCustomFieldLabelRequest,
    UpdateFieldRequest,
};
use crate::security::secrets::SecretString;

use crate::core::errors::AppError;

use super::state::{
    AppState, ConfirmAction, ConfirmDialog, CreateFlow, Dialog, MAX_DESCRIPTION_CHARS,
    MAX_NAME_CHARS, MAX_PALETTE_QUERY_CHARS, MAX_VALUE_CHARS, Mode, PAGE_SIZE, PaletteState,
    RevealState, TextAction, TextDialog, TuiAction, TypePicker, clamp_offset, filter_palette,
    next_page_offset, palette_entries, prev_page_offset, push_bounded, relabel_supported,
};
use super::theme::Theme;
use super::{TuiOptions, screens};

/// Idle period after which the session locks itself.
const IDLE_LOCK: Duration = Duration::from_secs(300);
/// Event poll cadence; also bounds idle-lock detection latency.
const POLL: Duration = Duration::from_millis(500);
/// Clipboard auto-clear delay requested for copies.
const CLIPBOARD_CLEAR_SECONDS: u64 = 45;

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
        execute!(stdout, EnterAlternateScreen)?;
        Ok(Self {
            terminal: Terminal::new(CrosstermBackend::new(stdout))?,
        })
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

/// Runs the credential manager until quit or lock.
pub(crate) fn run(
    service: &CredentialService,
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
    refresh_list(service, &mut state);
    refresh_details(service, &mut state);
    let mut last_activity = Instant::now();

    while !state.quit && !state.lock_requested {
        guard
            .terminal
            .draw(|frame| screens::render(frame, &state, theme))
            .map_err(|error| AppError::unclassified(error.to_string()))?;
        if !event::poll(POLL).map_err(|error| AppError::unclassified(error.to_string()))? {
            if last_activity.elapsed() >= IDLE_LOCK {
                state.lock_requested = true;
            }
            continue;
        }
        if let Event::Key(key) =
            event::read().map_err(|error| AppError::unclassified(error.to_string()))?
        {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            last_activity = Instant::now();
            handle_key(service, &mut state, key);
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
        query: if state.query.is_empty() {
            None
        } else {
            Some(state.query.clone())
        },
        template_id: None,
        tags: vec![],
        tag_match: TagMatch::All,
        without_tags: false,
        folder: None,
        unfiled: false,
        include_descendants: false,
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

fn handle_key(service: &CredentialService, state: &mut AppState, key: KeyEvent) {
    match state.mode {
        Mode::Help => {
            if matches!(key.code, KeyCode::Esc | KeyCode::Char('q' | '?')) {
                state.mode = Mode::Normal;
            }
        }
        Mode::RevealView => handle_reveal_key(service, state, key),
        Mode::ConfirmDialog => handle_dialog_key(service, state, key),
        Mode::Create => handle_create_key(service, state, key),
        Mode::Search => handle_search_key(service, state, key),
        Mode::Normal => handle_normal_key(service, state, key),
        Mode::Details => handle_details_key(service, state, key),
        Mode::Palette => handle_palette_key(service, state, key),
    }
}

/// Action-key mapping for the credential-list focus. Navigation keys and the
/// palette opener are mode transitions handled inline; everything here is a
/// pure key-to-action mapping shared with the palette tests.
fn normal_action_for_key(code: KeyCode) -> Option<TuiAction> {
    Some(match code {
        KeyCode::Char('q') => TuiAction::Quit,
        KeyCode::Char('L') => TuiAction::LockAndExit,
        KeyCode::Char('?') => TuiAction::ShowHelp,
        KeyCode::Char('/') => TuiAction::StartSearch,
        KeyCode::Char('R') => TuiAction::RefreshList,
        KeyCode::Char('n') => TuiAction::CreateCredential,
        KeyCode::Char('m') => TuiAction::RenameCredential,
        KeyCode::Char('i') => TuiAction::EditDescription,
        KeyCode::Char('d') => TuiAction::DuplicateCredential,
        KeyCode::Char('D') | KeyCode::Delete => TuiAction::RemoveCredential,
        KeyCode::Char('[') | KeyCode::PageUp => TuiAction::PrevPage,
        KeyCode::Char(']') | KeyCode::PageDown => TuiAction::NextPage,
        _ => return None,
    })
}

/// Action-key mapping for the details/fields focus.
fn details_action_for_key(code: KeyCode) -> Option<TuiAction> {
    Some(match code {
        KeyCode::Char('q') => TuiAction::Quit,
        KeyCode::Char('?') => TuiAction::ShowHelp,
        KeyCode::Char('m') => TuiAction::RenameCredential,
        KeyCode::Char('i') => TuiAction::EditDescription,
        KeyCode::Char('e') => TuiAction::EditFieldValue,
        KeyCode::Char('x') => TuiAction::ClearFieldValue,
        KeyCode::Char('a') => TuiAction::AddCustomField,
        KeyCode::Char('l') => TuiAction::RelabelField,
        KeyCode::Char('r') => TuiAction::RevealField,
        KeyCode::Char('c') => TuiAction::CopyField,
        KeyCode::Char('[') | KeyCode::PageUp => TuiAction::PrevPage,
        KeyCode::Char(']') | KeyCode::PageDown => TuiAction::NextPage,
        _ => return None,
    })
}

fn handle_normal_key(service: &CredentialService, state: &mut AppState, key: KeyEvent) {
    match key.code {
        KeyCode::Char('j') | KeyCode::Down => {
            state.select_next();
            refresh_details(service, state);
        }
        KeyCode::Char('k') | KeyCode::Up => {
            state.select_prev();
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
                dispatch(service, state, action);
            }
        }
    }
}

fn handle_details_key(service: &CredentialService, state: &mut AppState, key: KeyEvent) {
    match key.code {
        KeyCode::Esc | KeyCode::Char('h') | KeyCode::Left => state.mode = Mode::Normal,
        KeyCode::Char('j') | KeyCode::Down => state.field_next(),
        KeyCode::Char('k') | KeyCode::Up => state.field_prev(),
        KeyCode::Char(':') => open_palette(state),
        _ => {
            if let Some(action) = details_action_for_key(key.code) {
                dispatch(service, state, action);
            }
        }
    }
}

/// Central action dispatcher. Keybindings and command-palette rows both
/// resolve to `TuiAction` variants and converge here, so a palette row can
/// never diverge from or bypass the keybinding action path.
fn dispatch(service: &CredentialService, state: &mut AppState, action: TuiAction) {
    match action {
        TuiAction::Quit => state.quit = true,
        TuiAction::LockAndExit => state.lock_requested = true,
        TuiAction::ShowHelp => state.mode = Mode::Help,
        TuiAction::StartSearch => {
            state.query.clear();
            state.mode = Mode::Search;
        }
        TuiAction::RefreshList => {
            refresh_list(service, state);
            refresh_details(service, state);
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
    refresh_list(service, state);
    refresh_details(service, state);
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
fn open_palette(state: &mut AppState) {
    state.palette = Some(PaletteState {
        query: String::new(),
        index: 0,
        return_mode: state.mode,
    });
    state.mode = Mode::Palette;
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

fn handle_palette_key(service: &CredentialService, state: &mut AppState, key: KeyEvent) {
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
                Some(action) => dispatch(service, state, action),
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
            state.mode = Mode::Normal;
            refresh_list(service, state);
            refresh_details(service, state);
        }
        KeyCode::Enter => {
            state.mode = Mode::Normal;
            refresh_list(service, state);
            refresh_details(service, state);
        }
        KeyCode::Backspace => {
            state.query.pop();
            state.offset = 0;
            refresh_list(service, state);
        }
        // Every search-text change restarts at the first page so the operator
        // is never stranded on a deep offset of a narrowing result set.
        KeyCode::Char(_) if text_input_char(&mut state.query, key, MAX_NAME_CHARS) => {
            state.offset = 0;
            refresh_list(service, state);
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

fn handle_dialog_key(service: &CredentialService, state: &mut AppState, key: KeyEvent) {
    let Some(dialog) = state.dialog.take() else {
        state.mode = Mode::Normal;
        return;
    };
    match dialog {
        Dialog::Confirm(confirm) => match key.code {
            KeyCode::Enter => {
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
                }
            }
            KeyCode::Esc => state.mode = confirm.return_mode,
            _ => state.dialog = Some(Dialog::Confirm(confirm)),
        },
        Dialog::TypePicker(picker) => handle_type_picker_key(state, picker, key),
        Dialog::Text(mut text) => match key.code {
            KeyCode::Esc => {
                state.mode = text.return_mode;
            }
            KeyCode::Backspace => {
                text.buffer.pop();
                state.dialog = Some(Dialog::Text(text));
            }
            KeyCode::Char(_) => {
                let bound = text.bound;
                text_input_char(&mut text.buffer, key, bound);
                state.dialog = Some(Dialog::Text(text));
            }
            KeyCode::Enter => {
                let action = text.action;
                let buffer = std::mem::take(&mut text.buffer);
                state.mode = text.return_mode;
                submit_text(service, state, action, buffer);
            }
            _ => state.dialog = Some(Dialog::Text(text)),
        },
    }
}

// The buffer is taken by value deliberately: ownership of the zeroizing
// secret buffer transfers into this function so exactly one scope is
// responsible for dropping (and thereby zeroizing) it.
#[allow(clippy::needless_pass_by_value)]
fn submit_text(
    service: &CredentialService,
    state: &mut AppState,
    action: TextAction,
    buffer: Zeroizing<String>,
) {
    match action {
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
                    refresh_list(service, state);
                    refresh_details(service, state);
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
                    refresh_list(service, state);
                    refresh_details(service, state);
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
            refresh_list(service, state);
            refresh_details(service, state);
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
            refresh_list(service, state);
            refresh_details(service, state);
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

fn handle_reveal_key(service: &CredentialService, state: &mut AppState, key: KeyEvent) {
    match key.code {
        KeyCode::Esc | KeyCode::Char('q') => state.clear_reveal(),
        // Clipboard exposure is an independently authorized action and shares
        // the exact details-pane copy path, including its explicit confirm.
        KeyCode::Char('c') => copy_action(service, state),
        _ => {}
    }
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
            refresh_list(service, state);
            refresh_details(service, state);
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
    use ratatui::backend::TestBackend;
    use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

    use super::super::state::{
        AppState, Dialog, Mode, PALETTE_ENTRIES, PaletteState, RevealState, TextAction, TuiAction,
        TypePicker,
    };
    use super::super::theme::{Theme, ThemeId};
    use crate::modules::credential::domain::{
        CopyPolicy, CredentialDetails, CredentialField, CredentialFieldType, CredentialId,
        CredentialSummary, ExportPolicy, FieldKey, FieldOrigin, FieldValueState,
        ReauthenticationPolicy, RevealPolicy, TemplateId, ValidationConstraints, VaultId,
    };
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
    fn every_palette_action_is_reachable_from_a_keybinding() {
        // The palette must never be the only path to an action: every row
        // dispatches a `TuiAction` that at least one real keybinding in the
        // normal or details focus also produces, so palette dispatch can
        // never diverge into a palette-only fake action.
        let candidates: Vec<KeyCode> = ('a'..='z')
            .chain('A'..='Z')
            .chain(['/', '?', '[', ']'])
            .map(KeyCode::Char)
            .chain([KeyCode::Delete, KeyCode::PageUp, KeyCode::PageDown])
            .collect();
        let mut reachable = Vec::new();
        for code in candidates {
            if let Some(action) = super::normal_action_for_key(code) {
                reachable.push(action);
            }
            if let Some(action) = super::details_action_for_key(code) {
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
    fn toolbar_renders_page_range_and_lock_state() {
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
            text.contains("101-101 of 250 credentials"),
            "toolbar must render the offset-aware range, got: {text}"
        );
        assert!(text.contains("page 2/3"));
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
}
