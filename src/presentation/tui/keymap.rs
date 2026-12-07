//! Keybinding source of truth for navigation, action routing, palette reachability,
//! and the help overlay. Help text is derived from these descriptors so it cannot
//! drift away from the keys the application actually handles.

use ratatui::crossterm::event::KeyCode;

use super::state::{AppState, Mode, TuiAction, View};

/// One top-level navigation destination. The same descriptors drive the
/// header, global key handling, and help overlay.
#[derive(Debug, Clone, Copy)]
pub(crate) struct NavBinding {
    /// Key shown in navigation and help.
    pub(crate) key: char,
    /// Action dispatched by the key.
    pub(crate) action: TuiAction,
    /// Full label used when the header has room.
    pub(crate) label: &'static str,
    /// Compact label for narrower terminals.
    pub(crate) compact_label: &'static str,
    /// Shortest label for the 80-column minimum.
    pub(crate) narrow_label: &'static str,
}

const fn nav(
    key: char,
    action: TuiAction,
    label: &'static str,
    compact_label: &'static str,
    narrow_label: &'static str,
) -> NavBinding {
    NavBinding {
        key,
        action,
        label,
        compact_label,
        narrow_label,
    }
}

/// Credentials workspace navigation order.
pub(crate) const CREDENTIALS_NAV: &[NavBinding] = &[
    nav(
        '7',
        TuiAction::OpenDashboard,
        "Dashboard",
        "Dashboard",
        "Dash",
    ),
    nav(
        '1',
        TuiAction::SwitchToCredentialsMode,
        "All Credentials",
        "All",
        "All",
    ),
    nav(
        '3',
        TuiAction::SwitchToNotesMode,
        "Secure Notes",
        "Notes",
        "Notes",
    ),
    nav(
        '5',
        TuiAction::SwitchToFolders,
        "Folders",
        "Folders",
        "Fold",
    ),
    nav('6', TuiAction::SwitchToTags, "Tags", "Tags", "Tags"),
];

/// Projects workspace navigation order. The project filter is a local key,
/// not a global navigation destination, and is rendered separately.
pub(crate) const PROJECTS_NAV: &[NavBinding] = &[
    nav(
        '7',
        TuiAction::OpenDashboard,
        "Dashboard",
        "Dashboard",
        "Dash",
    ),
    nav(
        '2',
        TuiAction::SwitchToProjectsMode,
        "Projects",
        "Projects",
        "Proj",
    ),
];

/// Shared destinations available from both workspaces.
pub(crate) const SHARED_NAV: &[NavBinding] = &[
    nav('4', TuiAction::OpenUsageView, "Usage", "Usage", "Use"),
    nav(
        'S',
        TuiAction::OpenSecurityView,
        "Security",
        "Security",
        "Sec",
    ),
];

/// Every top-level navigation binding, used for global key handling and help.
pub(crate) const ALL_NAV: &[NavBinding] = &[
    nav(
        '1',
        TuiAction::SwitchToCredentialsMode,
        "All Credentials",
        "All",
        "Cred",
    ),
    nav(
        '2',
        TuiAction::SwitchToProjectsMode,
        "Projects",
        "Projects",
        "Proj",
    ),
    nav(
        '3',
        TuiAction::SwitchToNotesMode,
        "Secure Notes",
        "Notes",
        "Notes",
    ),
    nav('4', TuiAction::OpenUsageView, "Usage", "Usage", "Use"),
    nav(
        '5',
        TuiAction::SwitchToFolders,
        "Folders",
        "Folders",
        "Fold",
    ),
    nav('6', TuiAction::SwitchToTags, "Tags", "Tags", "Tags"),
    nav(
        '7',
        TuiAction::OpenDashboard,
        "Dashboard",
        "Dashboard",
        "Dash",
    ),
    nav(
        'S',
        TuiAction::OpenSecurityView,
        "Security",
        "Security",
        "Sec",
    ),
];

/// Resolves a global navigation key to its action.
#[must_use]
pub(crate) fn navigation_action(character: char) -> Option<TuiAction> {
    ALL_NAV
        .iter()
        .find(|binding| binding.key == character)
        .map(|binding| binding.action)
}

/// One action binding. `help_label` is present only for actions that belong in
/// the contextual help overlay; the complete binding still participates in
/// routing and palette-reachability tests.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ActionBinding {
    /// Physical key that triggers the action.
    pub(crate) code: KeyCode,
    /// Action routed by the key.
    pub(crate) action: TuiAction,
    /// Help description; `None` keeps the action out of the compact overlay.
    pub(crate) help_label: Option<&'static str>,
}

const fn action(
    code: KeyCode,
    action: TuiAction,
    help_label: Option<&'static str>,
) -> ActionBinding {
    ActionBinding {
        code,
        action,
        help_label,
    }
}

macro_rules! bind {
    ($key:expr, $action:expr, $label:expr) => {
        action(KeyCode::Char($key), $action, Some($label))
    };
    ($key:expr, $action:expr) => {
        action(KeyCode::Char($key), $action, None)
    };
}

/// Credential-list bindings.
pub(crate) const NORMAL_BINDINGS: &[ActionBinding] = &[
    bind!('q', TuiAction::Quit),
    bind!('L', TuiAction::LockAndExit),
    bind!('?', TuiAction::ShowHelp),
    bind!('/', TuiAction::StartSearch, "search"),
    bind!('R', TuiAction::RefreshList, "refresh"),
    bind!('S', TuiAction::OpenSecurityView),
    bind!('n', TuiAction::CreateCredential, "new credential"),
    bind!('m', TuiAction::RenameCredential, "rename"),
    bind!('i', TuiAction::EditDescription),
    bind!('d', TuiAction::DuplicateCredential),
    bind!('D', TuiAction::RemoveCredential),
    action(KeyCode::Delete, TuiAction::RemoveCredential, None),
    bind!('[', TuiAction::PrevPage, "previous page"),
    action(KeyCode::PageUp, TuiAction::PrevPage, None),
    bind!(']', TuiAction::NextPage, "next page"),
    action(KeyCode::PageDown, TuiAction::NextPage, None),
    bind!('b', TuiAction::CyclePane, "next pane"),
    bind!('N', TuiAction::ToggleNotesView),
    bind!('P', TuiAction::ToggleProjectsView),
    bind!('v', TuiAction::ToggleMark),
    bind!('V', TuiAction::ClearMarks),
    bind!('f', TuiAction::FilterByFolder),
    bind!('U', TuiAction::FilterUnfiled),
    bind!('u', TuiAction::ClearOrgFilter),
    bind!('F', TuiAction::CreateFolder),
    bind!('w', TuiAction::RenameFolder),
    bind!('E', TuiAction::EditFolderDescription),
    bind!('B', TuiAction::MoveFolder),
    bind!('X', TuiAction::RemoveFolder),
    bind!('M', TuiAction::MoveCredentialsToFolder),
    bind!('O', TuiAction::MoveCredentialsToRoot),
    bind!('C', TuiAction::CreateTag),
    bind!('W', TuiAction::RenameTag),
    bind!('x', TuiAction::RemoveTag),
    bind!('A', TuiAction::AssignTag),
    bind!('z', TuiAction::UnassignTag),
    bind!('T', TuiAction::AddTagFilter),
    bind!('a', TuiAction::ToggleTagMatch),
    bind!('y', TuiAction::MergeTags),
];

/// Details/field bindings.
pub(crate) const DETAILS_BINDINGS: &[ActionBinding] = &[
    bind!('q', TuiAction::Quit),
    bind!('?', TuiAction::ShowHelp),
    bind!('S', TuiAction::OpenSecurityView),
    bind!('m', TuiAction::RenameCredential, "rename"),
    bind!('i', TuiAction::EditDescription, "edit description"),
    bind!('e', TuiAction::EditFieldValue, "edit value"),
    bind!('x', TuiAction::ClearFieldValue, "clear value"),
    bind!('a', TuiAction::AddCustomField, "add field"),
    bind!('l', TuiAction::RelabelField, "relabel field"),
    bind!('r', TuiAction::RevealField, "reveal"),
    bind!('c', TuiAction::CopyField, "copy"),
    bind!('Y', TuiAction::CreateAttachedNote),
    bind!('Z', TuiAction::ViewCredentialNotes),
    bind!('[', TuiAction::PrevPage, "previous page"),
    action(KeyCode::PageUp, TuiAction::PrevPage, None),
    bind!(']', TuiAction::NextPage, "next page"),
    action(KeyCode::PageDown, TuiAction::NextPage, None),
];

/// Secure-notes bindings.
pub(crate) const NOTES_BINDINGS: &[ActionBinding] = &[
    bind!('n', TuiAction::CreateNote, "new note"),
    bind!('e', TuiAction::EditNote, "edit note"),
    bind!('m', TuiAction::RenameNote, "rename"),
    bind!('r', TuiAction::RevealNote, "reveal"),
    bind!('c', TuiAction::CopyNote, "copy"),
    bind!('p', TuiAction::ToggleNotePin, "pin / unpin"),
    bind!('D', TuiAction::RemoveNote),
    action(KeyCode::Delete, TuiAction::RemoveNote, None),
    bind!('o', TuiAction::AssignNoteFolder, "assign folder"),
    bind!('t', TuiAction::EditNoteTags, "edit tags"),
    bind!('u', TuiAction::ClearNoteFilter, "clear note filter"),
    bind!('q', TuiAction::Quit),
    bind!('L', TuiAction::LockAndExit),
    bind!('?', TuiAction::ShowHelp),
    bind!('b', TuiAction::CyclePane),
    bind!('N', TuiAction::ToggleNotesView),
    bind!('P', TuiAction::ToggleProjectsView),
];

/// Security-view bindings.
pub(crate) const SECURITY_BINDINGS: &[ActionBinding] = &[
    bind!('q', TuiAction::Quit),
    bind!('L', TuiAction::LockAndExit),
    bind!('?', TuiAction::ShowHelp),
    bind!('R', TuiAction::RefreshSecurity, "refresh"),
    bind!('v', TuiAction::VerifyIntegrity, "verify integrity"),
    bind!('V', TuiAction::VerifyKeyFile, "verify key file"),
    bind!('c', TuiAction::ChangeKeyPassphrase, "change passphrase"),
    bind!('p', TuiAction::CopyProtectedKey, "copy protected key"),
    bind!('s', TuiAction::CreateShareKey, "create share key"),
    bind!('d', TuiAction::ToggleSecurityDetails, "technical details"),
    bind!('b', TuiAction::CloseSecurityView),
    bind!('S', TuiAction::CloseSecurityView),
];

fn lookup(bindings: &[ActionBinding], code: KeyCode) -> Option<TuiAction> {
    bindings
        .iter()
        .find(|binding| binding.code == code)
        .map(|binding| binding.action)
}

/// Action lookup for the credential list.
#[must_use]
pub(crate) fn normal_action(code: KeyCode) -> Option<TuiAction> {
    lookup(NORMAL_BINDINGS, code)
}

/// Action lookup for the details pane.
#[must_use]
pub(crate) fn details_action(code: KeyCode) -> Option<TuiAction> {
    lookup(DETAILS_BINDINGS, code)
}

/// Action lookup for secure notes.
#[must_use]
pub(crate) fn notes_action(code: KeyCode) -> Option<TuiAction> {
    lookup(NOTES_BINDINGS, code)
}

/// Action lookup for security.
#[must_use]
pub(crate) fn security_action(code: KeyCode) -> Option<TuiAction> {
    lookup(SECURITY_BINDINGS, code)
}

/// A row rendered in the help overlay.
#[derive(Debug, Clone)]
pub(crate) struct HelpRow {
    /// Key spelling.
    pub(crate) keys: String,
    /// Description.
    pub(crate) label: &'static str,
}

/// A titled group of help rows.
#[derive(Debug)]
pub(crate) struct HelpGroup {
    /// Group title.
    pub(crate) title: &'static str,
    /// Rows in display order.
    pub(crate) rows: Vec<HelpRow>,
}

/// Human-readable key spelling for help. Derived from the physical key so a
/// descriptor cannot advertise a key the router does not handle.
fn key_name(code: KeyCode) -> String {
    match code {
        KeyCode::Char(' ') => "Space".to_owned(),
        KeyCode::Char(character) => character.to_string(),
        KeyCode::Enter => "Enter".to_owned(),
        KeyCode::Esc => "Esc".to_owned(),
        KeyCode::Tab => "Tab".to_owned(),
        KeyCode::BackTab => "BackTab".to_owned(),
        KeyCode::Up => "Up".to_owned(),
        KeyCode::Down => "Down".to_owned(),
        KeyCode::Left => "Left".to_owned(),
        KeyCode::Right => "Right".to_owned(),
        KeyCode::Home => "Home".to_owned(),
        KeyCode::End => "End".to_owned(),
        KeyCode::PageUp => "PageUp".to_owned(),
        KeyCode::PageDown => "PageDown".to_owned(),
        KeyCode::Delete => "Delete".to_owned(),
        other => format!("{other:?}"),
    }
}

fn binding_help(bindings: &[ActionBinding]) -> Vec<HelpRow> {
    bindings
        .iter()
        .filter_map(|binding| {
            binding.help_label.map(|label| HelpRow {
                keys: key_name(binding.code),
                label,
            })
        })
        .collect()
}

fn navigation_help() -> Vec<HelpRow> {
    ALL_NAV
        .iter()
        .map(|binding| HelpRow {
            keys: binding.key.to_string(),
            label: binding.label,
        })
        .collect()
}

fn local(keys: &'static str, label: &'static str) -> HelpRow {
    HelpRow {
        keys: keys.to_owned(),
        label,
    }
}

/// Builds the help overlay for the current workspace. Global navigation comes
/// from the same bindings as the header; contextual groups name only real
/// actions for that surface.
#[must_use]
pub(crate) fn help_groups(state: &AppState) -> Vec<HelpGroup> {
    vec![global_help(), contextual_help(state)]
}

fn global_help() -> HelpGroup {
    let mut rows = navigation_help();
    rows.extend([
        local(":", "command palette"),
        local("?", "this help"),
        local("L", "lock and exit"),
        local("q", "quit"),
    ]);
    HelpGroup {
        title: "Global",
        rows,
    }
}

fn contextual_help(state: &AppState) -> HelpGroup {
    match state.org.view {
        View::Credentials if state.mode == Mode::Details => HelpGroup {
            title: "Credential fields",
            rows: binding_help(DETAILS_BINDINGS),
        },
        View::Credentials if state.org.pane == super::state::Pane::Tree => HelpGroup {
            title: "Folders",
            rows: vec![
                local("j/k or arrows", "move"),
                local("l/h", "expand / collapse"),
                local("Enter", "filter by folder"),
                local("F", "new folder"),
                local("E", "edit description"),
                local("B / X", "move / remove folder"),
                local("u", "clear filters"),
            ],
        },
        View::Credentials => credentials_help(),
        View::Notes => HelpGroup {
            title: "Secure notes",
            rows: {
                let mut rows = vec![local("j/k or arrows", "move"), local("Tab", "cycle pane")];
                rows.extend(binding_help(NOTES_BINDINGS));
                rows
            },
        },
        View::Tags => HelpGroup {
            title: "Tags",
            rows: vec![
                local("j/k or arrows", "move"),
                local("Enter", "filter by tag"),
                local("n / m / D", "new / rename / remove"),
                local("a", "toggle match any / all"),
                local("T", "add to filter"),
            ],
        },
        View::Projects => projects_help(),
        View::ProjectsDashboard => HelpGroup {
            title: "Projects dashboard",
            rows: vec![
                local("j/k or arrows", "scroll"),
                local("Tab", "other dashboard"),
                local("R", "refresh"),
                local("Esc", "back to projects"),
            ],
        },
        View::CredentialsDashboard => HelpGroup {
            title: "Credentials dashboard",
            rows: vec![
                local("j/k or arrows", "scroll"),
                local("Tab", "other dashboard"),
                local("R", "refresh"),
                local("Esc", "back to credentials"),
            ],
        },
        View::Usage => HelpGroup {
            title: "Usage",
            rows: vec![
                local("Tab", "next tab"),
                local("j/k or arrows", "move"),
                local("Enter", "open detail"),
                local("p / e / s", "project / environment / status filter"),
                local("c", "clear filters"),
                local("R", "refresh"),
                local("Esc", "back"),
            ],
        },
        View::Security => HelpGroup {
            title: "Security",
            rows: {
                let mut rows = vec![local("j/k or arrows", "scroll"), local("Esc or S", "back")];
                rows.extend(binding_help(SECURITY_BINDINGS));
                rows
            },
        },
    }
}

fn credentials_help() -> HelpGroup {
    let mut rows = vec![
        local("j/k or arrows", "move"),
        local("Enter", "open fields"),
        local("Tab", "cycle pane"),
    ];
    rows.extend(binding_help(NORMAL_BINDINGS));
    HelpGroup {
        title: "Credentials",
        rows,
    }
}

fn projects_help() -> HelpGroup {
    HelpGroup {
        title: "Projects",
        rows: vec![
            local("Tab", "next pane"),
            local("j/k or arrows", "move"),
            local("n / e / m", "new / edit / rename"),
            local("d / D", "duplicate / remove"),
            local("i", "import or variable description"),
            local("c / v", "compare / validate"),
            local("h", "revision history"),
            local("s", "set default environment"),
            local("x", "run environment"),
            local("/", "filter projects"),
            local("R", "refresh"),
            local("P or Esc", "back to credentials"),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ALL_NAV, CREDENTIALS_NAV, PROJECTS_NAV, SHARED_NAV, help_groups, navigation_action,
        normal_action, security_action,
    };
    use crate::presentation::tui::state::{AppState, TuiAction, View};
    use ratatui::crossterm::event::KeyCode;

    #[test]
    fn navigation_descriptors_are_unique_and_resolvable() {
        for binding in ALL_NAV {
            assert_eq!(navigation_action(binding.key), Some(binding.action));
            assert!(
                CREDENTIALS_NAV
                    .iter()
                    .chain(PROJECTS_NAV)
                    .chain(SHARED_NAV)
                    .any(|nav| nav.key == binding.key && nav.action == binding.action),
                "global navigation {} must come from a workspace descriptor",
                binding.key
            );
        }
        let mut keys: Vec<char> = ALL_NAV.iter().map(|binding| binding.key).collect();
        let total = keys.len();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), total, "global navigation keys must be unique");
    }

    #[test]
    fn help_uses_current_navigation_bindings() {
        let state = AppState::new(None);
        let groups = help_groups(&state);
        let global = &groups[0];
        for binding in ALL_NAV {
            assert!(
                global
                    .rows
                    .iter()
                    .any(|row| row.keys == binding.key.to_string() && row.label == binding.label),
                "help must describe the current {} binding",
                binding.key
            );
        }
        assert!(!global.rows.iter().any(|row| row.keys == "1-4"));
        assert!(
            !global
                .rows
                .iter()
                .any(|row| row.label.contains("notes / security"))
        );
    }

    #[test]
    fn security_help_marks_technical_disclosure() {
        let mut state = AppState::new(None);
        state.org.view = View::Security;
        let groups = help_groups(&state);
        let security = groups.last().expect("security group");
        assert!(
            security
                .rows
                .iter()
                .any(|row| row.keys == "d" && row.label == "technical details")
        );
        assert_eq!(
            security_action(KeyCode::Char('d')),
            Some(TuiAction::ToggleSecurityDetails)
        );
    }

    #[test]
    fn action_lookup_preserves_aliases() {
        assert_eq!(
            normal_action(KeyCode::Char('D')),
            Some(TuiAction::RemoveCredential)
        );
        assert_eq!(
            normal_action(KeyCode::Delete),
            Some(TuiAction::RemoveCredential)
        );
    }
}
