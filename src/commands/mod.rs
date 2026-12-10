//! Command tree registration and typed executable-route dispatch.

pub(crate) mod add;
pub(crate) mod agent;
pub(crate) mod audit;
pub(crate) mod auth;
pub(crate) mod backup;
pub(crate) mod context;
pub(crate) mod credential;
pub(crate) mod db;
pub(crate) mod desktop;
pub(crate) mod destroy;
pub(crate) mod doctor;
pub(crate) mod edit;
pub(crate) mod env;
pub(crate) mod export;
pub(crate) mod field;
pub(crate) mod folder;
pub(crate) mod frames;
pub(crate) mod generate;
pub(crate) mod get;
pub(crate) mod grant;
pub(crate) mod has;
pub(crate) mod import;
pub(crate) mod init;
pub(crate) mod item;
pub(crate) mod key;
pub(crate) mod list;
pub(crate) mod ls;
pub(crate) mod migrate;
pub(crate) mod mv;
pub(crate) mod note;
pub(crate) mod policy;
pub(crate) mod project;
pub(crate) mod recovery;
pub(crate) mod remove;
pub(crate) mod rm;
pub(crate) mod run;
#[path = "run-config/mod.rs"]
pub(crate) mod run_config;
pub(crate) mod security;
pub(crate) mod service;
pub(crate) mod session;
pub(crate) mod stats;
pub(crate) mod status;
pub(crate) mod support;
pub(crate) mod tag;
pub(crate) mod tui;
pub(crate) mod update;
pub(crate) mod usage;
pub(crate) mod vault;
pub(crate) mod view;

use clap::ArgMatches;

use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::AppError;

/// Builds the centralized CLI parser command tree.
pub(crate) fn root_command() -> clap::Command {
    clap::Command::new("kavrix")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Local-first secrets firewall for developers, applications, and AI agents.")
        .disable_help_subcommand(true)
        .before_help("New here? Run `kavrix init` to set up your first vault, then `kavrix add <name>` to store a secret.\n")

        .subcommand(init::command())
        .subcommand(auth::command())
        .subcommand(destroy::command())
        .subcommand(add::command())
        .subcommand(get::command())
        .subcommand(ls::command())
        .subcommand(list::command())
        .subcommand(edit::command())
        .subcommand(remove::command())
        .subcommand(credential::command())
        .subcommand(folder::command())
        .subcommand(tag::command())
        .subcommand(project::command())
        .subcommand(env::command())
        .subcommand(usage::command())
        .subcommand(view::command())
        .subcommand(stats::command())
        .subcommand(rm::command())
        .subcommand(has::command())
        .subcommand(mv::command())
        .subcommand(recovery::command())
        .subcommand(security::command())
        .subcommand(vault::command())
        .subcommand(key::command())
        .subcommand(generate::command())
        .subcommand(run::command())
        .subcommand(run_config::command())
        .subcommand(policy::command())
        .subcommand(grant::command())
        .subcommand(audit::command())
        .subcommand(agent::command())
        .subcommand(tui::command())
        .subcommand(desktop::command())
        .subcommand(status::command())
        .subcommand(doctor::command())
        .subcommand(session::command())
        .subcommand(context::command())
        .subcommand(service::command())
        .subcommand(item::command())
        .subcommand(field::command())
        .subcommand(note::command())
        .subcommand(backup::command())
        .subcommand(import::command())
        .subcommand(export::command())
        .subcommand(update::command())
        .subcommand(frames::command())
        .subcommand(db::command())
        .subcommand(migrate::command())
}

/// Typed executable command route. Non-executing groups are intentionally absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum CommandRoute {
    /// `kavrix init`.
    Init,
    /// `kavrix auth status`.
    AuthStatus,
    /// `kavrix auth verify`.
    AuthVerify,
    /// `kavrix auth change-passphrase`.
    AuthChangePassphrase,
    /// `kavrix auth recover`.
    AuthRecover,
    /// `kavrix destroy`.
    Destroy,
    /// `kavrix add`.
    Add,
    /// `kavrix get`.
    Get,
    /// `kavrix ls`.
    Ls,
    /// `kavrix view`.
    View,
    /// `kavrix stats`.
    Stats,
    /// `kavrix rm`.
    Rm,
    /// `kavrix has`.
    Has,
    /// `kavrix mv`.
    Mv,
    /// `kavrix list`.
    List,
    /// `kavrix edit`.
    Edit,
    /// `kavrix remove`.
    Remove,
    /// `kavrix credential create`.
    CredentialCreate,
    /// `kavrix credential list`.
    CredentialList,
    /// `kavrix credential show`.
    CredentialShow,
    /// `kavrix credential edit`.
    CredentialEdit,
    /// `kavrix credential rename`.
    CredentialRename,
    /// `kavrix credential duplicate`.
    CredentialDuplicate,
    /// `kavrix credential remove`.
    CredentialRemove,
    /// `kavrix credential field add`.
    CredentialFieldAdd,
    /// `kavrix credential field list`.
    CredentialFieldList,
    /// `kavrix credential field get`.
    CredentialFieldGet,
    /// `kavrix credential field edit`.
    CredentialFieldEdit,
    /// `kavrix credential field remove`.
    CredentialFieldRemove,
    /// `kavrix recovery create`.
    RecoveryCreate,
    /// `kavrix recovery verify`.
    RecoveryVerify,
    /// `kavrix recovery revoke`.
    RecoveryRevoke,
    /// `kavrix recovery status`.
    RecoveryStatus,
    /// `kavrix recovery use`.
    RecoveryUse,
    /// `kavrix vault list`.
    VaultList,
    /// `kavrix vault status`.
    VaultStatus,
    /// `kavrix key status`.
    KeyStatus,
    /// `kavrix key verify`.
    KeyVerify,
    /// `kavrix key copy`.
    KeyCopy,
    /// `kavrix key rewrap`.
    KeyRewrap,
    /// `kavrix key change-passphrase`.
    KeyChangePassphrase,
    /// `kavrix key share`.
    KeyShare,
    /// `kavrix security status`.
    SecurityStatus,
    /// `kavrix security inspect`.
    SecurityInspect,
    /// `kavrix security verify`.
    SecurityVerify,
    /// `kavrix security crypto`.
    SecurityCrypto,
    /// `kavrix security integrity`.
    SecurityIntegrity,
    /// `kavrix generate`.
    Generate,
    /// `kavrix import env`.
    ImportEnv,
    /// `kavrix import archive`.
    ImportArchive,
    /// `kavrix export`.
    Export,
    /// `kavrix backup create`.
    BackupCreate,
    /// `kavrix backup verify`.
    BackupVerify,
    /// `kavrix backup restore`.
    BackupRestore,
    /// `kavrix backup restore-firewall`.
    BackupRestoreFirewall,
    /// `kavrix context create`.
    ContextCreate,
    /// `kavrix context list`.
    ContextList,
    /// `kavrix context rename`.
    ContextRename,
    /// `kavrix context remove`.
    ContextRemove,
    /// `kavrix service create`.
    ServiceCreate,
    /// `kavrix service list`.
    ServiceList,
    /// `kavrix service rename`.
    ServiceRename,
    /// `kavrix service remove`.
    ServiceRemove,
    /// `kavrix item create`.
    ItemCreate,
    /// `kavrix item list`.
    ItemList,
    /// `kavrix item show`.
    ItemShow,
    /// `kavrix item rename`.
    ItemRename,
    /// `kavrix item remove`.
    ItemRemove,
    /// `kavrix item history restore`.
    ItemHistoryRestore,
    /// `kavrix item history list`.
    ItemHistoryList,
    /// `kavrix item history show`.
    ItemHistoryShow,
    /// `kavrix field set`.
    FieldSet,
    /// `kavrix field list`.
    FieldList,
    /// `kavrix field get`.
    FieldGet,
    /// `kavrix field remove`.
    FieldRemove,
    /// `kavrix folder create`.
    FolderCreate,
    /// `kavrix folder list`.
    FolderList,
    /// `kavrix folder tree`.
    FolderTree,
    /// `kavrix folder show`.
    FolderShow,
    /// `kavrix folder rename`.
    FolderRename,
    /// `kavrix folder edit`.
    FolderEdit,
    /// `kavrix folder move`.
    FolderMove,
    /// `kavrix folder remove`.
    FolderRemove,
    /// `kavrix tag create`.
    TagCreate,
    /// `kavrix tag list`.
    TagList,
    /// `kavrix tag show`.
    TagShow,
    /// `kavrix tag rename`.
    TagRename,
    /// `kavrix tag edit`.
    TagEdit,
    /// `kavrix tag assign`.
    TagAssign,
    /// `kavrix tag unassign`.
    TagUnassign,
    /// `kavrix tag merge`.
    TagMerge,
    /// `kavrix tag remove`.
    TagRemove,
    /// `kavrix credential move`.
    CredentialMove,
    /// `kavrix note create`.
    NoteCreate,
    /// `kavrix note edit`.
    NoteEdit,
    /// `kavrix note rename`.
    NoteRename,
    /// `kavrix note pin`.
    NotePin,
    /// `kavrix note copy`.
    NoteCopy,
    /// `kavrix note unpin`.
    NoteUnpin,
    /// `kavrix note list`.
    NoteList,
    /// `kavrix note add`.
    NoteAdd,
    /// `kavrix note show`.
    NoteShow,
    /// `kavrix note remove`.
    NoteRemove,
    /// `kavrix note duplicate`.
    NoteDuplicate,
    /// `kavrix note restore`.
    NoteRestore,
    /// `kavrix note history list`.
    NoteHistoryList,
    /// `kavrix note history show`.
    NoteHistoryShow,
    /// `kavrix note history restore`.
    NoteHistoryRestore,
    /// `kavrix project create`.
    ProjectCreate,
    /// `kavrix project init`.
    ProjectInit,
    /// `kavrix project list`.
    ProjectList,
    /// `kavrix project show`.
    ProjectShow,
    /// `kavrix project edit`.
    ProjectEdit,
    /// `kavrix project rename`.
    ProjectRename,
    /// `kavrix project remove`.
    ProjectRemove,
    /// `kavrix project duplicate`.
    ProjectDuplicate,
    /// `kavrix project default-env`.
    ProjectDefaultEnv,
    /// `kavrix project root show`.
    ProjectRootShow,
    /// `kavrix project root set`.
    ProjectRootSet,
    /// `kavrix project root clear`.
    ProjectRootClear,
    /// `kavrix run-config list`.
    RunConfigList,
    /// `kavrix run-config create`.
    RunConfigCreate,
    /// `kavrix run-config edit`.
    RunConfigEdit,
    /// `kavrix run-config duplicate`.
    RunConfigDuplicate,
    /// `kavrix run-config remove`.
    RunConfigRemove,
    /// `kavrix env create`.
    EnvCreate,
    /// `kavrix env list`.
    EnvList,
    /// `kavrix env show`.
    EnvShow,
    /// `kavrix env edit`.
    EnvEdit,
    /// `kavrix env rename`.
    EnvRename,
    /// `kavrix env remove`.
    EnvRemove,
    /// `kavrix env clone`.
    EnvClone,
    /// `kavrix env validate`.
    EnvValidate,
    /// `kavrix env compare`.
    EnvCompare,
    /// `kavrix env import`.
    EnvImport,
    /// `kavrix env variable add`.
    EnvVariableAdd,
    /// `kavrix env variable update`.
    EnvVariableUpdate,
    /// `kavrix env variable remove`.
    EnvVariableRemove,
    /// `kavrix usage list`.
    UsageList,
    /// `kavrix usage stats`.
    UsageStats,
    /// `kavrix usage show`.
    UsageShow,
    /// `kavrix run`.
    Run,
    /// `kavrix policy mode`.
    PolicyMode,
    /// `kavrix policy candidates`.
    PolicyCandidates,
    /// `kavrix policy import`.
    PolicyImport,
    /// `kavrix policy snapshot`.
    PolicySnapshot,
    /// `kavrix policy create`.
    PolicyCreate,
    /// `kavrix policy check`.
    PolicyCheck,
    /// `kavrix policy explain`.
    PolicyExplain,
    /// `kavrix policy lint`.
    PolicyLint,
    /// `kavrix policy diff`.
    PolicyDiff,
    /// `kavrix policy suggest`.
    PolicySuggest,
    /// `kavrix policy list`.
    PolicyList,
    /// `kavrix policy show`.
    PolicyShow,
    /// `kavrix policy remove`.
    PolicyRemove,
    /// `kavrix grant create`.
    GrantCreate,
    /// `kavrix grant list`.
    GrantList,
    /// `kavrix grant show`.
    GrantShow,
    /// `kavrix grant revoke`.
    GrantRevoke,
    /// `kavrix audit`.
    Audit,
    /// `kavrix agent run`.
    AgentRun,
    /// `kavrix agent exec`.
    AgentExec,
    /// `kavrix session enable`.
    SessionEnable,
    /// `kavrix session status`.
    SessionStatus,
    /// `kavrix session revoke`.
    SessionRevoke,
    /// `kavrix tui`.
    Tui,
    /// `kavrix desktop`.
    Desktop,
    /// `kavrix status`.
    Status,
    /// `kavrix doctor`.
    Doctor,
    /// `kavrix doctor health`.
    DoctorHealth,
    /// `kavrix update`.
    Update,
    /// `kavrix frames`.
    Frames,
    /// `kavrix migrate preview`.
    MigratePreview,
    /// `kavrix migrate apply`.
    MigrateApply,
    /// `kavrix db init`.
    DbInit,
    /// `kavrix db status`.
    DbStatus,
    /// `kavrix db key status`.
    DbKeyStatus,
    /// `kavrix db key create`.
    DbKeyCreate,
    /// `kavrix db doctor health`.
    DbDoctorHealth,
    /// `kavrix db recovery create`.
    DbRecoveryCreate,
    /// `kavrix db recovery verify`.
    DbRecoveryVerify,
    /// `kavrix db recovery status`.
    DbRecoveryStatus,
    /// `kavrix db recovery revoke`.
    DbRecoveryRevoke,
    /// `kavrix db recovery use`.
    DbRecoveryUse,
    /// `kavrix db vault create`.
    DbVaultCreate,
    /// `kavrix db vault list`.
    DbVaultList,
    /// `kavrix db vault status`.
    DbVaultStatus,
    /// `kavrix db vault rename`.
    DbVaultRename,
    /// `kavrix db vault use`.
    DbVaultUse,
    /// `kavrix db vault remove`.
    DbVaultRemove,
    /// `kavrix db profile add`.
    DbProfileAdd,
    /// `kavrix db profile list`.
    DbProfileList,
    /// `kavrix db profile use`.
    DbProfileUse,
    /// `kavrix db profile status`.
    DbProfileStatus,
    /// `kavrix db profile remove`.
    DbProfileRemove,
    /// `kavrix db ping`.
    DbPing,
    /// `kavrix db migrate`.
    DbMigrate,
}

/// Static catalog of every executable leaf route.
///
/// Non-executing help groups are intentionally absent. Tests use this catalog
/// to prove that centralized parsing, typed dispatch, and the dedicated folder
/// layout cannot drift apart.
pub(crate) const EXECUTABLE_ROUTE_CATALOG: &[(CommandRoute, &[&str])] = &[
    (CommandRoute::Init, &["init"]),
    (CommandRoute::AuthStatus, &["auth", "status"]),
    (CommandRoute::AuthVerify, &["auth", "verify"]),
    (
        CommandRoute::AuthChangePassphrase,
        &["auth", "change-passphrase"],
    ),
    (CommandRoute::AuthRecover, &["auth", "recover"]),
    (CommandRoute::Destroy, &["destroy"]),
    (CommandRoute::Add, &["add"]),
    (CommandRoute::Get, &["get"]),
    (CommandRoute::Ls, &["ls"]),
    (CommandRoute::View, &["view"]),
    (CommandRoute::Stats, &["stats"]),
    (CommandRoute::Rm, &["rm"]),
    (CommandRoute::Has, &["has"]),
    (CommandRoute::Mv, &["mv"]),
    (CommandRoute::List, &["list"]),
    (CommandRoute::Edit, &["edit"]),
    (CommandRoute::Remove, &["remove"]),
    (CommandRoute::CredentialCreate, &["credential", "create"]),
    (CommandRoute::CredentialList, &["credential", "list"]),
    (CommandRoute::CredentialShow, &["credential", "show"]),
    (CommandRoute::CredentialEdit, &["credential", "edit"]),
    (CommandRoute::CredentialRename, &["credential", "rename"]),
    (
        CommandRoute::CredentialDuplicate,
        &["credential", "duplicate"],
    ),
    (CommandRoute::CredentialRemove, &["credential", "remove"]),
    (
        CommandRoute::CredentialFieldAdd,
        &["credential", "field", "add"],
    ),
    (
        CommandRoute::CredentialFieldList,
        &["credential", "field", "list"],
    ),
    (
        CommandRoute::CredentialFieldGet,
        &["credential", "field", "get"],
    ),
    (
        CommandRoute::CredentialFieldEdit,
        &["credential", "field", "edit"],
    ),
    (
        CommandRoute::CredentialFieldRemove,
        &["credential", "field", "remove"],
    ),
    (CommandRoute::RecoveryCreate, &["recovery", "create"]),
    (CommandRoute::RecoveryVerify, &["recovery", "verify"]),
    (CommandRoute::RecoveryRevoke, &["recovery", "revoke"]),
    (CommandRoute::RecoveryStatus, &["recovery", "status"]),
    (CommandRoute::RecoveryUse, &["recovery", "use"]),
    (CommandRoute::VaultList, &["vault", "list"]),
    (CommandRoute::VaultStatus, &["vault", "status"]),
    (CommandRoute::KeyStatus, &["key", "status"]),
    (CommandRoute::KeyVerify, &["key", "verify"]),
    (CommandRoute::KeyCopy, &["key", "copy"]),
    (CommandRoute::KeyRewrap, &["key", "rewrap"]),
    (
        CommandRoute::KeyChangePassphrase,
        &["key", "change-passphrase"],
    ),
    (CommandRoute::KeyShare, &["key", "share"]),
    (CommandRoute::SecurityStatus, &["security", "status"]),
    (CommandRoute::SecurityInspect, &["security", "inspect"]),
    (CommandRoute::SecurityVerify, &["security", "verify"]),
    (CommandRoute::SecurityCrypto, &["security", "crypto"]),
    (CommandRoute::SecurityIntegrity, &["security", "integrity"]),
    (CommandRoute::Generate, &["generate"]),
    (CommandRoute::ImportEnv, &["import", "env"]),
    (CommandRoute::ImportArchive, &["import", "archive"]),
    (CommandRoute::Export, &["export"]),
    (CommandRoute::BackupCreate, &["backup", "create"]),
    (CommandRoute::BackupVerify, &["backup", "verify"]),
    (CommandRoute::BackupRestore, &["backup", "restore"]),
    (
        CommandRoute::BackupRestoreFirewall,
        &["backup", "restore-firewall"],
    ),
    (CommandRoute::ContextCreate, &["context", "create"]),
    (CommandRoute::ContextList, &["context", "list"]),
    (CommandRoute::ContextRename, &["context", "rename"]),
    (CommandRoute::ContextRemove, &["context", "remove"]),
    (CommandRoute::ServiceCreate, &["service", "create"]),
    (CommandRoute::ServiceList, &["service", "list"]),
    (CommandRoute::ServiceRename, &["service", "rename"]),
    (CommandRoute::ServiceRemove, &["service", "remove"]),
    (CommandRoute::ItemCreate, &["item", "create"]),
    (CommandRoute::ItemList, &["item", "list"]),
    (CommandRoute::ItemShow, &["item", "show"]),
    (CommandRoute::ItemRename, &["item", "rename"]),
    (CommandRoute::ItemRemove, &["item", "remove"]),
    (
        CommandRoute::ItemHistoryRestore,
        &["item", "history", "restore"],
    ),
    (CommandRoute::ItemHistoryList, &["item", "history", "list"]),
    (CommandRoute::ItemHistoryShow, &["item", "history", "show"]),
    (CommandRoute::FieldSet, &["field", "set"]),
    (CommandRoute::FieldList, &["field", "list"]),
    (CommandRoute::FieldGet, &["field", "get"]),
    (CommandRoute::FieldRemove, &["field", "remove"]),
    (CommandRoute::FolderCreate, &["folder", "create"]),
    (CommandRoute::FolderList, &["folder", "list"]),
    (CommandRoute::FolderTree, &["folder", "tree"]),
    (CommandRoute::FolderShow, &["folder", "show"]),
    (CommandRoute::FolderRename, &["folder", "rename"]),
    (CommandRoute::FolderEdit, &["folder", "edit"]),
    (CommandRoute::FolderMove, &["folder", "move"]),
    (CommandRoute::FolderRemove, &["folder", "remove"]),
    (CommandRoute::TagCreate, &["tag", "create"]),
    (CommandRoute::TagList, &["tag", "list"]),
    (CommandRoute::TagShow, &["tag", "show"]),
    (CommandRoute::TagRename, &["tag", "rename"]),
    (CommandRoute::TagEdit, &["tag", "edit"]),
    (CommandRoute::TagAssign, &["tag", "assign"]),
    (CommandRoute::TagUnassign, &["tag", "unassign"]),
    (CommandRoute::TagMerge, &["tag", "merge"]),
    (CommandRoute::TagRemove, &["tag", "remove"]),
    (CommandRoute::CredentialMove, &["credential", "move"]),
    (CommandRoute::NoteCreate, &["note", "create"]),
    (CommandRoute::NoteEdit, &["note", "edit"]),
    (CommandRoute::NoteRename, &["note", "rename"]),
    (CommandRoute::NotePin, &["note", "pin"]),
    (CommandRoute::NoteCopy, &["note", "copy"]),
    (CommandRoute::NoteUnpin, &["note", "unpin"]),
    (CommandRoute::NoteList, &["note", "list"]),
    (CommandRoute::NoteAdd, &["note", "add"]),
    (CommandRoute::NoteShow, &["note", "show"]),
    (CommandRoute::NoteRemove, &["note", "remove"]),
    (CommandRoute::NoteDuplicate, &["note", "duplicate"]),
    (CommandRoute::NoteRestore, &["note", "restore"]),
    (CommandRoute::NoteHistoryList, &["note", "history", "list"]),
    (CommandRoute::NoteHistoryShow, &["note", "history", "show"]),
    (
        CommandRoute::NoteHistoryRestore,
        &["note", "history", "restore"],
    ),
    (CommandRoute::ProjectCreate, &["project", "create"]),
    (CommandRoute::ProjectInit, &["project", "init"]),
    (CommandRoute::ProjectList, &["project", "list"]),
    (CommandRoute::ProjectShow, &["project", "show"]),
    (CommandRoute::ProjectEdit, &["project", "edit"]),
    (CommandRoute::ProjectRename, &["project", "rename"]),
    (CommandRoute::ProjectRemove, &["project", "remove"]),
    (CommandRoute::ProjectDuplicate, &["project", "duplicate"]),
    (CommandRoute::ProjectDefaultEnv, &["project", "default-env"]),
    (CommandRoute::ProjectRootShow, &["project", "root", "show"]),
    (CommandRoute::ProjectRootSet, &["project", "root", "set"]),
    (
        CommandRoute::ProjectRootClear,
        &["project", "root", "clear"],
    ),
    (CommandRoute::RunConfigList, &["run-config", "list"]),
    (CommandRoute::RunConfigCreate, &["run-config", "create"]),
    (CommandRoute::RunConfigEdit, &["run-config", "edit"]),
    (
        CommandRoute::RunConfigDuplicate,
        &["run-config", "duplicate"],
    ),
    (CommandRoute::RunConfigRemove, &["run-config", "remove"]),
    (CommandRoute::EnvCreate, &["env", "create"]),
    (CommandRoute::EnvList, &["env", "list"]),
    (CommandRoute::EnvShow, &["env", "show"]),
    (CommandRoute::EnvEdit, &["env", "edit"]),
    (CommandRoute::EnvRename, &["env", "rename"]),
    (CommandRoute::EnvRemove, &["env", "remove"]),
    (CommandRoute::EnvClone, &["env", "clone"]),
    (CommandRoute::EnvValidate, &["env", "validate"]),
    (CommandRoute::EnvCompare, &["env", "compare"]),
    (CommandRoute::EnvImport, &["env", "import"]),
    (CommandRoute::EnvVariableAdd, &["env", "variable", "add"]),
    (
        CommandRoute::EnvVariableUpdate,
        &["env", "variable", "update"],
    ),
    (
        CommandRoute::EnvVariableRemove,
        &["env", "variable", "remove"],
    ),
    (CommandRoute::UsageList, &["usage", "list"]),
    (CommandRoute::UsageStats, &["usage", "stats"]),
    (CommandRoute::UsageShow, &["usage", "show"]),
    (CommandRoute::Run, &["run"]),
    (CommandRoute::PolicyMode, &["policy", "mode"]),
    (CommandRoute::PolicyCandidates, &["policy", "candidates"]),
    (CommandRoute::PolicyImport, &["policy", "import"]),
    (CommandRoute::PolicySnapshot, &["policy", "snapshot"]),
    (CommandRoute::PolicyCreate, &["policy", "create"]),
    (CommandRoute::PolicyCheck, &["policy", "check"]),
    (CommandRoute::PolicyExplain, &["policy", "explain"]),
    (CommandRoute::PolicyLint, &["policy", "lint"]),
    (CommandRoute::PolicyDiff, &["policy", "diff"]),
    (CommandRoute::PolicySuggest, &["policy", "suggest"]),
    (CommandRoute::PolicyList, &["policy", "list"]),
    (CommandRoute::PolicyShow, &["policy", "show"]),
    (CommandRoute::PolicyRemove, &["policy", "remove"]),
    (CommandRoute::GrantCreate, &["grant", "create"]),
    (CommandRoute::GrantList, &["grant", "list"]),
    (CommandRoute::GrantShow, &["grant", "show"]),
    (CommandRoute::GrantRevoke, &["grant", "revoke"]),
    (CommandRoute::Audit, &["audit"]),
    (CommandRoute::AgentRun, &["agent", "run"]),
    (CommandRoute::AgentExec, &["agent", "exec"]),
    (CommandRoute::SessionEnable, &["session", "enable"]),
    (CommandRoute::SessionStatus, &["session", "status"]),
    (CommandRoute::SessionRevoke, &["session", "revoke"]),
    (CommandRoute::Tui, &["tui"]),
    (CommandRoute::Desktop, &["desktop"]),
    (CommandRoute::Status, &["status"]),
    (CommandRoute::Doctor, &["doctor"]),
    (CommandRoute::DoctorHealth, &["doctor", "health"]),
    (CommandRoute::Update, &["update"]),
    (CommandRoute::Frames, &["frames"]),
    (CommandRoute::MigratePreview, &["migrate", "preview"]),
    (CommandRoute::MigrateApply, &["migrate", "apply"]),
    (CommandRoute::DbInit, &["db", "init"]),
    (CommandRoute::DbStatus, &["db", "status"]),
    (CommandRoute::DbKeyStatus, &["db", "key", "status"]),
    (CommandRoute::DbKeyCreate, &["db", "key", "create"]),
    (CommandRoute::DbDoctorHealth, &["db", "doctor", "health"]),
    (
        CommandRoute::DbRecoveryCreate,
        &["db", "recovery", "create"],
    ),
    (
        CommandRoute::DbRecoveryVerify,
        &["db", "recovery", "verify"],
    ),
    (
        CommandRoute::DbRecoveryStatus,
        &["db", "recovery", "status"],
    ),
    (
        CommandRoute::DbRecoveryRevoke,
        &["db", "recovery", "revoke"],
    ),
    (CommandRoute::DbRecoveryUse, &["db", "recovery", "use"]),
    (CommandRoute::DbVaultCreate, &["db", "vault", "create"]),
    (CommandRoute::DbVaultList, &["db", "vault", "list"]),
    (CommandRoute::DbVaultStatus, &["db", "vault", "status"]),
    (CommandRoute::DbVaultRename, &["db", "vault", "rename"]),
    (CommandRoute::DbVaultUse, &["db", "vault", "use"]),
    (CommandRoute::DbVaultRemove, &["db", "vault", "remove"]),
    (CommandRoute::DbProfileAdd, &["db", "profile", "add"]),
    (CommandRoute::DbProfileList, &["db", "profile", "list"]),
    (CommandRoute::DbProfileUse, &["db", "profile", "use"]),
    (CommandRoute::DbProfileStatus, &["db", "profile", "status"]),
    (CommandRoute::DbProfileRemove, &["db", "profile", "remove"]),
    (CommandRoute::DbPing, &["db", "ping"]),
    (CommandRoute::DbMigrate, &["db", "migrate"]),
];

impl CommandRoute {
    /// Resolves a canonical parsed leaf path.
    pub(crate) fn resolve(path: &[String]) -> Option<Self> {
        EXECUTABLE_ROUTE_CATALOG
            .iter()
            .find(|(_, catalog_path)| {
                path.len() == catalog_path.len()
                    && path
                        .iter()
                        .map(String::as_str)
                        .zip(catalog_path.iter().copied())
                        .all(|(actual, expected)| actual == expected)
            })
            .map(|(route, _)| *route)
    }
}

/// Dispatches one typed route to the command folder's thin execution adapter.
#[allow(clippy::too_many_lines)]
pub(crate) fn execute_route(
    route: CommandRoute,
    matches: &ArgMatches,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    match route {
        CommandRoute::Init => crate::commands::init::execute(matches, invocation, context),
        CommandRoute::AuthStatus => {
            crate::commands::auth::status::execute(matches, invocation, context)
        }
        CommandRoute::AuthVerify => {
            crate::commands::auth::verify::execute(matches, invocation, context)
        }
        CommandRoute::AuthChangePassphrase => {
            crate::commands::auth::change_passphrase::execute(matches, invocation, context)
        }
        CommandRoute::AuthRecover => {
            crate::commands::auth::recover::execute(matches, invocation, context)
        }
        CommandRoute::Destroy => crate::commands::destroy::execute(matches, invocation, context),
        CommandRoute::Add => crate::commands::add::execute(matches, invocation, context),
        CommandRoute::Get => crate::commands::get::execute(matches, invocation, context),
        CommandRoute::Ls => crate::commands::ls::execute(matches, invocation, context),
        CommandRoute::View => crate::commands::view::execute(matches, invocation, context),
        CommandRoute::Stats => crate::commands::stats::execute(matches, invocation, context),
        CommandRoute::Rm => crate::commands::rm::execute(matches, invocation, context),
        CommandRoute::Has => crate::commands::has::execute(matches, invocation, context),
        CommandRoute::Mv => crate::commands::mv::execute(matches, invocation, context),
        CommandRoute::List => crate::commands::list::execute(matches, invocation, context),
        CommandRoute::Edit => crate::commands::edit::execute(matches, invocation, context),
        CommandRoute::Remove => crate::commands::remove::execute(matches, invocation, context),
        CommandRoute::CredentialCreate => {
            crate::commands::credential::create::execute(matches, invocation, context)
        }
        CommandRoute::CredentialList => {
            crate::commands::credential::list::execute(matches, invocation, context)
        }
        CommandRoute::CredentialShow => {
            crate::commands::credential::show::execute(matches, invocation, context)
        }
        CommandRoute::CredentialEdit => {
            crate::commands::credential::edit::execute(matches, invocation, context)
        }
        CommandRoute::CredentialRename => {
            crate::commands::credential::rename::execute(matches, invocation, context)
        }
        CommandRoute::CredentialDuplicate => {
            crate::commands::credential::duplicate::execute(matches, invocation, context)
        }
        CommandRoute::CredentialRemove => {
            crate::commands::credential::remove::execute(matches, invocation, context)
        }
        CommandRoute::CredentialFieldAdd => {
            crate::commands::credential::field::add::execute(matches, invocation, context)
        }
        CommandRoute::CredentialFieldList => {
            crate::commands::credential::field::list::execute(matches, invocation, context)
        }
        CommandRoute::CredentialFieldGet => {
            crate::commands::credential::field::get::execute(matches, invocation, context)
        }
        CommandRoute::CredentialFieldEdit => {
            crate::commands::credential::field::edit::execute(matches, invocation, context)
        }
        CommandRoute::CredentialFieldRemove => {
            crate::commands::credential::field::remove::execute(matches, invocation, context)
        }
        CommandRoute::RecoveryCreate => {
            crate::commands::recovery::create::execute(matches, invocation, context)
        }
        CommandRoute::RecoveryVerify => {
            crate::commands::recovery::verify::execute(matches, invocation, context)
        }
        CommandRoute::RecoveryRevoke => {
            crate::commands::recovery::revoke::execute(matches, invocation, context)
        }
        CommandRoute::RecoveryStatus => {
            crate::commands::recovery::status::execute(matches, invocation, context)
        }
        CommandRoute::RecoveryUse => {
            crate::commands::recovery::r#use::execute(matches, invocation, context)
        }
        CommandRoute::VaultList => {
            crate::commands::vault::list::execute(matches, invocation, context)
        }
        CommandRoute::VaultStatus => {
            crate::commands::vault::status::execute(matches, invocation, context)
        }
        CommandRoute::KeyStatus => {
            crate::commands::key::status::execute(matches, invocation, context)
        }
        CommandRoute::KeyVerify => {
            crate::commands::key::verify::execute(matches, invocation, context)
        }
        CommandRoute::KeyCopy => crate::commands::key::copy::execute(matches, invocation, context),
        CommandRoute::KeyRewrap => {
            crate::commands::key::rewrap::execute(matches, invocation, context)
        }
        CommandRoute::KeyChangePassphrase => {
            crate::commands::key::change_passphrase::execute(matches, invocation, context)
        }
        CommandRoute::KeyShare => {
            crate::commands::key::share::execute(matches, invocation, context)
        }
        CommandRoute::SecurityStatus => {
            crate::commands::security::status::execute(matches, invocation, context)
        }
        CommandRoute::SecurityInspect => {
            crate::commands::security::inspect::execute(matches, invocation, context)
        }
        CommandRoute::SecurityVerify => {
            crate::commands::security::verify::execute(matches, invocation, context)
        }
        CommandRoute::SecurityCrypto => {
            crate::commands::security::crypto::execute(matches, invocation, context)
        }
        CommandRoute::SecurityIntegrity => {
            crate::commands::security::integrity::execute(matches, invocation, context)
        }
        CommandRoute::Generate => crate::commands::generate::execute(matches, invocation, context),
        CommandRoute::ImportEnv => {
            crate::commands::import::env::execute(matches, invocation, context)
        }
        CommandRoute::ImportArchive => {
            crate::commands::import::archive::execute(matches, invocation, context)
        }
        CommandRoute::Export => crate::commands::export::execute(matches, invocation, context),
        CommandRoute::BackupCreate => {
            crate::commands::backup::create::execute(matches, invocation, context)
        }
        CommandRoute::BackupVerify => {
            crate::commands::backup::verify::execute(matches, invocation, context)
        }
        CommandRoute::BackupRestore => {
            crate::commands::backup::restore::execute(matches, invocation, context)
        }
        CommandRoute::BackupRestoreFirewall => {
            crate::commands::backup::restore_firewall::execute(matches, invocation, context)
        }
        CommandRoute::ContextCreate => {
            crate::commands::context::create::execute(matches, invocation, context)
        }
        CommandRoute::ContextList => {
            crate::commands::context::list::execute(matches, invocation, context)
        }
        CommandRoute::ContextRename => {
            crate::commands::context::rename::execute(matches, invocation, context)
        }
        CommandRoute::ContextRemove => {
            crate::commands::context::remove::execute(matches, invocation, context)
        }
        CommandRoute::ServiceCreate => {
            crate::commands::service::create::execute(matches, invocation, context)
        }
        CommandRoute::ServiceList => {
            crate::commands::service::list::execute(matches, invocation, context)
        }
        CommandRoute::ServiceRename => {
            crate::commands::service::rename::execute(matches, invocation, context)
        }
        CommandRoute::ServiceRemove => {
            crate::commands::service::remove::execute(matches, invocation, context)
        }
        CommandRoute::ItemCreate => {
            crate::commands::item::create::execute(matches, invocation, context)
        }
        CommandRoute::ItemList => {
            crate::commands::item::list::execute(matches, invocation, context)
        }
        CommandRoute::ItemShow => {
            crate::commands::item::show::execute(matches, invocation, context)
        }
        CommandRoute::ItemRename => {
            crate::commands::item::rename::execute(matches, invocation, context)
        }
        CommandRoute::ItemRemove => {
            crate::commands::item::remove::execute(matches, invocation, context)
        }
        CommandRoute::ItemHistoryRestore => {
            crate::commands::item::history::restore::execute(matches, invocation, context)
        }
        CommandRoute::ItemHistoryList => {
            crate::commands::item::history::list::execute(matches, invocation, context)
        }
        CommandRoute::ItemHistoryShow => {
            crate::commands::item::history::show::execute(matches, invocation, context)
        }
        CommandRoute::FieldSet => {
            crate::commands::field::set::execute(matches, invocation, context)
        }
        CommandRoute::FieldList => {
            crate::commands::field::list::execute(matches, invocation, context)
        }
        CommandRoute::FieldGet => {
            crate::commands::field::get::execute(matches, invocation, context)
        }
        CommandRoute::FieldRemove => {
            crate::commands::field::remove::execute(matches, invocation, context)
        }
        CommandRoute::FolderCreate => {
            crate::commands::folder::create::execute(matches, invocation, context)
        }
        CommandRoute::FolderList => {
            crate::commands::folder::list::execute(matches, invocation, context)
        }
        CommandRoute::FolderTree => {
            crate::commands::folder::tree::execute(matches, invocation, context)
        }
        CommandRoute::FolderShow => {
            crate::commands::folder::show::execute(matches, invocation, context)
        }
        CommandRoute::FolderRename => {
            crate::commands::folder::rename::execute(matches, invocation, context)
        }
        CommandRoute::FolderEdit => {
            crate::commands::folder::edit::execute(matches, invocation, context)
        }
        CommandRoute::FolderMove => {
            crate::commands::folder::r#move::execute(matches, invocation, context)
        }
        CommandRoute::FolderRemove => {
            crate::commands::folder::remove::execute(matches, invocation, context)
        }
        CommandRoute::TagCreate => {
            crate::commands::tag::create::execute(matches, invocation, context)
        }
        CommandRoute::TagList => crate::commands::tag::list::execute(matches, invocation, context),
        CommandRoute::TagShow => crate::commands::tag::show::execute(matches, invocation, context),
        CommandRoute::TagRename => {
            crate::commands::tag::rename::execute(matches, invocation, context)
        }
        CommandRoute::TagEdit => crate::commands::tag::edit::execute(matches, invocation, context),
        CommandRoute::TagAssign => {
            crate::commands::tag::assign::execute(matches, invocation, context)
        }
        CommandRoute::TagUnassign => {
            crate::commands::tag::unassign::execute(matches, invocation, context)
        }
        CommandRoute::TagMerge => {
            crate::commands::tag::merge::execute(matches, invocation, context)
        }
        CommandRoute::TagRemove => {
            crate::commands::tag::remove::execute(matches, invocation, context)
        }
        CommandRoute::CredentialMove => {
            crate::commands::credential::r#move::execute(matches, invocation, context)
        }
        CommandRoute::NoteCreate => {
            crate::commands::note::create::execute(matches, invocation, context)
        }
        CommandRoute::NoteEdit => {
            crate::commands::note::edit::execute(matches, invocation, context)
        }
        CommandRoute::NoteRename => {
            crate::commands::note::rename::execute(matches, invocation, context)
        }
        CommandRoute::NotePin => crate::commands::note::pin::execute(matches, invocation, context),
        CommandRoute::NoteCopy => {
            crate::commands::note::copy::execute(matches, invocation, context)
        }
        CommandRoute::NoteUnpin => {
            crate::commands::note::unpin::execute(matches, invocation, context)
        }
        CommandRoute::NoteList => {
            crate::commands::note::list::execute(matches, invocation, context)
        }
        CommandRoute::NoteAdd => crate::commands::note::add::execute(matches, invocation, context),
        CommandRoute::NoteShow => {
            crate::commands::note::show::execute(matches, invocation, context)
        }
        CommandRoute::NoteRemove => {
            crate::commands::note::remove::execute(matches, invocation, context)
        }
        CommandRoute::NoteDuplicate => {
            crate::commands::note::duplicate::execute(matches, invocation, context)
        }
        CommandRoute::NoteRestore => {
            crate::commands::note::restore::execute(matches, invocation, context)
        }
        CommandRoute::NoteHistoryList => {
            crate::commands::note::history::list::execute(matches, invocation, context)
        }
        CommandRoute::NoteHistoryShow => {
            crate::commands::note::history::show::execute(matches, invocation, context)
        }
        CommandRoute::NoteHistoryRestore => {
            crate::commands::note::history::restore::execute(matches, invocation, context)
        }
        CommandRoute::ProjectCreate => {
            crate::commands::project::create::execute(matches, invocation, context)
        }
        CommandRoute::ProjectInit => {
            crate::commands::project::init::execute(matches, invocation, context)
        }
        CommandRoute::ProjectList => {
            crate::commands::project::list::execute(matches, invocation, context)
        }
        CommandRoute::ProjectShow => {
            crate::commands::project::show::execute(matches, invocation, context)
        }
        CommandRoute::ProjectEdit => {
            crate::commands::project::edit::execute(matches, invocation, context)
        }
        CommandRoute::ProjectRename => {
            crate::commands::project::rename::execute(matches, invocation, context)
        }
        CommandRoute::ProjectRemove => {
            crate::commands::project::remove::execute(matches, invocation, context)
        }
        CommandRoute::ProjectDuplicate => {
            crate::commands::project::duplicate::execute(matches, invocation, context)
        }
        CommandRoute::ProjectDefaultEnv => {
            crate::commands::project::default_env::execute(matches, invocation, context)
        }
        CommandRoute::ProjectRootShow => {
            crate::commands::project::root::show::execute(matches, invocation, context)
        }
        CommandRoute::ProjectRootSet => {
            crate::commands::project::root::set::execute(matches, invocation, context)
        }
        CommandRoute::ProjectRootClear => {
            crate::commands::project::root::clear::execute(matches, invocation, context)
        }
        CommandRoute::RunConfigList => {
            crate::commands::run_config::list::execute(matches, invocation, context)
        }
        CommandRoute::RunConfigCreate => {
            crate::commands::run_config::create::execute(matches, invocation, context)
        }
        CommandRoute::RunConfigEdit => {
            crate::commands::run_config::edit::execute(matches, invocation, context)
        }
        CommandRoute::RunConfigDuplicate => {
            crate::commands::run_config::duplicate::execute(matches, invocation, context)
        }
        CommandRoute::RunConfigRemove => {
            crate::commands::run_config::remove::execute(matches, invocation, context)
        }
        CommandRoute::EnvCreate => {
            crate::commands::env::create::execute(matches, invocation, context)
        }
        CommandRoute::EnvList => crate::commands::env::list::execute(matches, invocation, context),
        CommandRoute::EnvShow => crate::commands::env::show::execute(matches, invocation, context),
        CommandRoute::EnvEdit => crate::commands::env::edit::execute(matches, invocation, context),
        CommandRoute::EnvRename => {
            crate::commands::env::rename::execute(matches, invocation, context)
        }
        CommandRoute::EnvRemove => {
            crate::commands::env::remove::execute(matches, invocation, context)
        }
        CommandRoute::EnvClone => {
            crate::commands::env::clone::execute(matches, invocation, context)
        }
        CommandRoute::EnvValidate => {
            crate::commands::env::validate::execute(matches, invocation, context)
        }
        CommandRoute::EnvCompare => {
            crate::commands::env::compare::execute(matches, invocation, context)
        }
        CommandRoute::EnvImport => {
            crate::commands::env::import::execute(matches, invocation, context)
        }
        CommandRoute::EnvVariableAdd => {
            crate::commands::env::variable::add::execute(matches, invocation, context)
        }
        CommandRoute::EnvVariableUpdate => {
            crate::commands::env::variable::update::execute(matches, invocation, context)
        }
        CommandRoute::EnvVariableRemove => {
            crate::commands::env::variable::remove::execute(matches, invocation, context)
        }
        CommandRoute::UsageList => {
            crate::commands::usage::list::execute(matches, invocation, context)
        }
        CommandRoute::UsageStats => {
            crate::commands::usage::stats::execute(matches, invocation, context)
        }
        CommandRoute::UsageShow => {
            crate::commands::usage::show::execute(matches, invocation, context)
        }
        CommandRoute::Run => crate::commands::run::execute(matches, invocation, context),
        CommandRoute::PolicyMode => {
            crate::commands::policy::mode::execute(matches, invocation, context)
        }
        CommandRoute::PolicyCandidates => {
            crate::commands::policy::candidates::execute(matches, invocation, context)
        }
        CommandRoute::PolicyImport => {
            crate::commands::policy::import::execute(matches, invocation, context)
        }
        CommandRoute::PolicySnapshot => {
            crate::commands::policy::snapshot::execute(matches, invocation, context)
        }
        CommandRoute::PolicyCreate => {
            crate::commands::policy::create::execute(matches, invocation, context)
        }
        CommandRoute::PolicyCheck => {
            crate::commands::policy::check::execute(matches, invocation, context)
        }
        CommandRoute::PolicyExplain => {
            crate::commands::policy::explain::execute(matches, invocation, context)
        }
        CommandRoute::PolicyLint => {
            crate::commands::policy::lint::execute(matches, invocation, context)
        }
        CommandRoute::PolicyDiff => {
            crate::commands::policy::diff::execute(matches, invocation, context)
        }
        CommandRoute::PolicySuggest => {
            crate::commands::policy::suggest::execute(matches, invocation, context)
        }
        CommandRoute::PolicyList => {
            crate::commands::policy::list::execute(matches, invocation, context)
        }
        CommandRoute::PolicyShow => {
            crate::commands::policy::show::execute(matches, invocation, context)
        }
        CommandRoute::PolicyRemove => {
            crate::commands::policy::remove::execute(matches, invocation, context)
        }
        CommandRoute::GrantCreate => {
            crate::commands::grant::create::execute(matches, invocation, context)
        }
        CommandRoute::GrantList => {
            crate::commands::grant::list::execute(matches, invocation, context)
        }
        CommandRoute::GrantShow => {
            crate::commands::grant::show::execute(matches, invocation, context)
        }
        CommandRoute::GrantRevoke => {
            crate::commands::grant::revoke::execute(matches, invocation, context)
        }
        CommandRoute::Audit => crate::commands::audit::execute(matches, invocation, context),
        CommandRoute::AgentRun => {
            crate::commands::agent::run::execute(matches, invocation, context)
        }
        CommandRoute::AgentExec => {
            crate::commands::agent::exec::execute(matches, invocation, context)
        }
        CommandRoute::SessionEnable => {
            crate::commands::session::enable::execute(matches, invocation, context)
        }
        CommandRoute::SessionStatus => {
            crate::commands::session::status::execute(matches, invocation, context)
        }
        CommandRoute::SessionRevoke => {
            crate::commands::session::revoke::execute(matches, invocation, context)
        }
        CommandRoute::Tui => crate::commands::tui::execute(matches, invocation, context),
        CommandRoute::Desktop => crate::commands::desktop::execute(matches, invocation, context),
        CommandRoute::Status => crate::commands::status::execute(matches, invocation, context),
        CommandRoute::Doctor => crate::commands::doctor::execute(matches, invocation, context),
        CommandRoute::DoctorHealth => {
            crate::commands::doctor::health::execute(matches, invocation, context)
        }
        CommandRoute::Update => crate::commands::update::execute(matches, invocation, context),
        CommandRoute::Frames => crate::commands::frames::execute(matches, invocation, context),
        CommandRoute::MigratePreview => {
            crate::commands::migrate::preview::execute(matches, invocation, context)
        }
        CommandRoute::MigrateApply => {
            crate::commands::migrate::apply::execute(matches, invocation, context)
        }
        CommandRoute::DbInit => crate::commands::db::init::execute(matches, invocation, context),
        CommandRoute::DbStatus => {
            crate::commands::db::status::execute(matches, invocation, context)
        }
        CommandRoute::DbKeyStatus => {
            crate::commands::db::key::status::execute(matches, invocation, context)
        }
        CommandRoute::DbKeyCreate => {
            crate::commands::db::key::create::execute(matches, invocation, context)
        }
        CommandRoute::DbDoctorHealth => {
            crate::commands::db::doctor::health::execute(matches, invocation, context)
        }
        CommandRoute::DbRecoveryCreate => {
            crate::commands::db::recovery::create::execute(matches, invocation, context)
        }
        CommandRoute::DbRecoveryVerify => {
            crate::commands::db::recovery::verify::execute(matches, invocation, context)
        }
        CommandRoute::DbRecoveryStatus => {
            crate::commands::db::recovery::status::execute(matches, invocation, context)
        }
        CommandRoute::DbRecoveryRevoke => {
            crate::commands::db::recovery::revoke::execute(matches, invocation, context)
        }
        CommandRoute::DbRecoveryUse => {
            crate::commands::db::recovery::r#use::execute(matches, invocation, context)
        }
        CommandRoute::DbVaultCreate => {
            crate::commands::db::vault::create::execute(matches, invocation, context)
        }
        CommandRoute::DbVaultList => {
            crate::commands::db::vault::list::execute(matches, invocation, context)
        }
        CommandRoute::DbVaultStatus => {
            crate::commands::db::vault::status::execute(matches, invocation, context)
        }
        CommandRoute::DbVaultRename => {
            crate::commands::db::vault::rename::execute(matches, invocation, context)
        }
        CommandRoute::DbVaultUse => {
            crate::commands::db::vault::r#use::execute(matches, invocation, context)
        }
        CommandRoute::DbVaultRemove => {
            crate::commands::db::vault::remove::execute(matches, invocation, context)
        }
        CommandRoute::DbProfileAdd => {
            crate::commands::db::profile::add::execute(matches, invocation, context)
        }
        CommandRoute::DbProfileList => {
            crate::commands::db::profile::list::execute(matches, invocation, context)
        }
        CommandRoute::DbProfileUse => {
            crate::commands::db::profile::r#use::execute(matches, invocation, context)
        }
        CommandRoute::DbProfileStatus => {
            crate::commands::db::profile::status::execute(matches, invocation, context)
        }
        CommandRoute::DbProfileRemove => {
            crate::commands::db::profile::remove::execute(matches, invocation, context)
        }
        CommandRoute::DbPing => crate::commands::db::ping::execute(matches, invocation, context),
        CommandRoute::DbMigrate => {
            crate::commands::db::migrate::execute(matches, invocation, context)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CommandRoute, EXECUTABLE_ROUTE_CATALOG};

    #[test]
    fn catalog_contains_exactly_the_approved_executable_surface() {
        // 166 existing routes + 25 additive project, environment, and usage
        // routes + 5 additive secure-note history routes (duplicate, restore,
        // history list/show/restore).
        assert_eq!(EXECUTABLE_ROUTE_CATALOG.len(), 197);
    }

    #[test]
    fn every_catalogued_route_resolves() {
        for (_, path) in EXECUTABLE_ROUTE_CATALOG {
            let owned = path
                .iter()
                .map(|segment| (*segment).to_owned())
                .collect::<Vec<_>>();
            assert!(
                CommandRoute::resolve(&owned).is_some(),
                "missing route {owned:?}"
            );
        }
    }

    #[test]
    fn every_catalogued_route_has_a_dedicated_folder_contract() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/commands");
        for (_, path) in EXECUTABLE_ROUTE_CATALOG {
            let folder = path
                .iter()
                .fold(root.clone(), |current, segment| current.join(segment));
            assert!(
                folder.is_dir(),
                "missing command folder {}",
                folder.display()
            );
            assert!(
                folder.join("args.rs").is_file(),
                "missing args.rs in {}",
                folder.display()
            );
            assert!(
                folder.join("command.rs").is_file(),
                "missing command.rs in {}",
                folder.display()
            );
        }
    }
}
