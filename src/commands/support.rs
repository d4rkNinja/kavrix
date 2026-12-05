//! Shared CLI command-shape builders.
//!
//! These helpers centralize only flags and positional shapes that are part of
//! the documented cross-command contract. Command-specific flags remain in
//! each command folder's `args.rs`.

pub(crate) mod credential;
pub(crate) mod credential_ops;
pub(crate) mod key_ops;
pub(crate) mod organization_ops;
pub(crate) mod project_ops;
pub(crate) mod security_ops;
pub(crate) mod storage_ops;

use clap::{Arg, ArgAction, Command};

use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome, FeatureArea};
use crate::core::errors::AppError;

/// Positional argument shape owned by one command.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PositionalSpec {
    pub(crate) name: &'static str,
    pub(crate) required: bool,
}

impl PositionalSpec {
    pub(crate) const fn required(name: &'static str) -> Self {
        Self {
            name,
            required: true,
        }
    }

    pub(crate) const fn optional(name: &'static str) -> Self {
        Self {
            name,
            required: false,
        }
    }
}

/// Variadic trailing argv capture used by pass-through commands.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TrailingSpec {
    pub(crate) name: &'static str,
    pub(crate) required: bool,
}

impl TrailingSpec {
    pub(crate) const fn required(name: &'static str) -> Self {
        Self {
            name,
            required: true,
        }
    }

    pub(crate) const fn optional(name: &'static str) -> Self {
        Self {
            name,
            required: false,
        }
    }
}

/// Scalar validation applied while parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ValueValidation {
    None,
    PositiveInteger,
}

/// Command-specific option shape.
#[derive(Debug, Clone, Copy)]
pub(crate) enum OptionSpec {
    Flag {
        id: &'static str,
        long: &'static str,
        help: &'static str,
    },
    Value {
        id: &'static str,
        long: &'static str,
        value_name: &'static str,
        help: &'static str,
        required: bool,
        default: Option<&'static str>,
        append: bool,
        validation: ValueValidation,
    },
    OptionalValue {
        id: &'static str,
        long: &'static str,
        value_name: &'static str,
        help: &'static str,
    },
}

/// Documented cross-command option blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OptionTemplate {
    LegacyDatabaseOnly,
    LegacyDatabase,
    LegacyKey,
    ProfileSelection,
    StructuredDatabase,
    ExecutionRouting,
    TransferRouting,
    DatabaseOwnerRouting,
    DatabaseOwnerRoutingNoKey,
    DatabaseSecrets,
    KeyOnly,
    AuthKey,
    ProfileConfig,
    TuiRouting,
}

/// Complete shape of one executable command.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CommandSpec {
    pub(crate) name: &'static str,
    pub(crate) about: &'static str,
    pub(crate) hidden: bool,
    pub(crate) positionals: &'static [PositionalSpec],
    pub(crate) templates: &'static [OptionTemplate],
    pub(crate) options: &'static [OptionSpec],
    pub(crate) trailing: Option<TrailingSpec>,
    pub(crate) usage: Option<&'static str>,
}

pub(crate) const fn flag(id: &'static str, long: &'static str, help: &'static str) -> OptionSpec {
    OptionSpec::Flag { id, long, help }
}

pub(crate) const fn value(
    id: &'static str,
    long: &'static str,
    value_name: &'static str,
    help: &'static str,
) -> OptionSpec {
    OptionSpec::Value {
        id,
        long,
        value_name,
        help,
        required: false,
        default: None,
        append: false,
        validation: ValueValidation::None,
    }
}

pub(crate) const fn required_value(
    id: &'static str,
    long: &'static str,
    value_name: &'static str,
    help: &'static str,
) -> OptionSpec {
    OptionSpec::Value {
        id,
        long,
        value_name,
        help,
        required: true,
        default: None,
        append: false,
        validation: ValueValidation::None,
    }
}

pub(crate) const fn defaulted_value(
    id: &'static str,
    long: &'static str,
    value_name: &'static str,
    help: &'static str,
    default: &'static str,
) -> OptionSpec {
    OptionSpec::Value {
        id,
        long,
        value_name,
        help,
        required: false,
        default: Some(default),
        append: false,
        validation: ValueValidation::None,
    }
}

pub(crate) const fn repeated_value(
    id: &'static str,
    long: &'static str,
    value_name: &'static str,
    help: &'static str,
) -> OptionSpec {
    OptionSpec::Value {
        id,
        long,
        value_name,
        help,
        required: false,
        default: None,
        append: true,
        validation: ValueValidation::None,
    }
}

pub(crate) const fn positive_value(
    id: &'static str,
    long: &'static str,
    value_name: &'static str,
    help: &'static str,
) -> OptionSpec {
    OptionSpec::Value {
        id,
        long,
        value_name,
        help,
        required: false,
        default: None,
        append: false,
        validation: ValueValidation::PositiveInteger,
    }
}

pub(crate) const JSON: OptionSpec = flag("json", "json", "Emit machine-readable output.");

fn positive_integer(raw: &str) -> Result<u32, String> {
    if raw.len() > 7 || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("expects a positive whole number".to_owned());
    }
    let value = raw
        .parse::<u32>()
        .map_err(|_| "expects a positive whole number".to_owned())?;
    if value == 0 {
        Err("expects a positive whole number".to_owned())
    } else {
        Ok(value)
    }
}

fn option_arg(spec: &OptionSpec) -> Arg {
    match *spec {
        OptionSpec::Flag { id, long, help } => Arg::new(id)
            .long(long)
            .help(help)
            .action(ArgAction::SetTrue),
        OptionSpec::Value {
            id,
            long,
            value_name,
            help,
            required,
            default,
            append,
            validation,
        } => {
            let mut arg = Arg::new(id)
                .long(long)
                .value_name(value_name)
                .help(help)
                .required(required)
                .action(if append {
                    ArgAction::Append
                } else {
                    ArgAction::Set
                });
            if let Some(default) = default {
                arg = arg.default_value(default);
            }
            if validation == ValueValidation::PositiveInteger {
                arg = arg.value_parser(positive_integer);
            }
            arg
        }
        OptionSpec::OptionalValue {
            id,
            long,
            value_name,
            help,
        } => Arg::new(id)
            .long(long)
            .value_name(value_name)
            .help(help)
            .num_args(0..=1)
            .action(ArgAction::Set),
    }
}

fn opt(id: &'static str, long: &'static str, value_name: &'static str, help: &'static str) -> Arg {
    option_arg(&value(id, long, value_name, help))
}

fn flg(id: &'static str, long: &'static str, help: &'static str) -> Arg {
    option_arg(&flag(id, long, help))
}

fn profile_config_args(command: Command) -> Command {
    command
        .arg(
            opt(
                "config-dir",
                "config-dir",
                "path",
                "Protected datastore-profile configuration directory.",
            )
            .conflicts_with("profile-config-dir"),
        )
        .arg(opt(
            "profile-config-dir",
            "profile-config-dir",
            "path",
            "Protected datastore-profile configuration directory.",
        ))
}

fn profile_selection_args(command: Command) -> Command {
    profile_config_args(command.arg(opt(
        "profile",
        "profile",
        "id",
        "Use one non-secret datastore profile for this command.",
    )))
}

fn legacy_database_only_args(command: Command) -> Command {
    command
        .arg(option_arg(&defaulted_value(
            "datastore",
            "datastore",
            "type",
            "Encrypted datastore: file or mongodb.",
            "file",
        )))
        .arg(opt("data-file", "data-file", "path", "Encrypted local vault file path."))
        .arg(flg(
            "allow-insecure-transport",
            "allow-insecure-transport",
            "Explicitly permit unencrypted transport to a non-local MongoDB (isolated networks only).",
        ))
        .arg(flg(
            "database-url-stdin",
            "database-url-stdin",
            "Read the MongoDB connection string from standard input (never from an argument).",
        ))
        .arg(opt("database", "database", "name", "MongoDB database name when it is not in the URI."))
        .arg(option_arg(&defaulted_value(
            "collection",
            "collection",
            "name",
            "MongoDB collection name.",
            "kavrix_vaults",
        )))
}

fn legacy_database_args(command: Command) -> Command {
    profile_selection_args(legacy_database_only_args(command))
        .arg(flg(
            "passphrase-stdin",
            "passphrase-stdin",
            "Read the key-file passphrase from standard input (never from an argument).",
        ))
        .arg(flg(
            "session",
            "session",
            "Unlock with the stored OS session (keychain-gated) instead of the passphrase.",
        ))
}

fn legacy_key_args(command: Command) -> Command {
    command
        .arg(option_arg(&defaulted_value(
            "key-file",
            "key-file",
            "path",
            "Protected portable-key file path.",
            "./kavrix.key",
        )))
        .arg(option_arg(&defaulted_value(
            "vault",
            "vault",
            "id",
            "Opaque vault identifier.",
            "default",
        )))
}

fn structured_database_args(command: Command) -> Command {
    profile_config_args(command)
        .arg(option_arg(&defaulted_value(
            "vault",
            "vault",
            "id",
            "Opaque database vault identifier.",
            "default",
        )))
        .arg(opt(
            "profile",
            "profile",
            "id",
            "Database profile identifier.",
        ))
        .arg(opt(
            "datastore",
            "datastore",
            "type",
            "Datastore routing override.",
        ))
        .arg(opt(
            "data-file",
            "data-file",
            "path",
            "Encrypted file datastore path.",
        ))
        .arg(opt(
            "database",
            "database",
            "name",
            "MongoDB database name.",
        ))
        .arg(opt(
            "collection",
            "collection",
            "name",
            "MongoDB vault collection name.",
        ))
        .arg(opt(
            "key-file",
            "key-file",
            "path",
            "Protected portable key-file path.",
        ))
        .arg(flg(
            "database-url-stdin",
            "database-url-stdin",
            "Read the MongoDB URL from protected stdin.",
        ))
        .arg(flg(
            "passphrase-stdin",
            "passphrase-stdin",
            "Read the key-file passphrase from protected stdin.",
        ))
        .arg(flg(
            "allow-insecure-transport",
            "allow-insecure-transport",
            "Allow explicitly requested insecure MongoDB transport.",
        ))
}

fn execution_routing_args(command: Command) -> Command {
    profile_config_args(command)
        .arg(opt("profile", "profile", "id", "Bound database profile."))
        .arg(opt("datastore", "datastore", "type", "Explicit datastore type override."))
        .arg(opt("data-file", "data-file", "path", "Local database file override."))
        .arg(opt("database", "database", "name", "MongoDB database name override."))
        .arg(opt("collection", "collection", "name", "MongoDB vault collection override."))
        .arg(opt("key-file", "key-file", "path", "Protected key file path override."))
        .arg(flg(
            "database-url-stdin",
            "database-url-stdin",
            "Read the MongoDB URI from standard input.",
        ))
        .arg(flg(
            "passphrase-stdin",
            "passphrase-stdin",
            "Read the key passphrase from standard input.",
        ))
        .arg(flg(
            "allow-insecure-transport",
            "allow-insecure-transport",
            "Explicitly permit unencrypted transport to a non-local MongoDB (isolated networks only).",
        ))
        .arg(option_arg(&defaulted_value(
            "vault",
            "vault",
            "id",
            "Opaque vault identifier holding the credentials.",
            "default",
        )))
}

fn transfer_routing_args(command: Command) -> Command {
    execution_routing_args(command).arg(flg(
        "session",
        "session",
        "Unlock with the stored OS session (keychain-gated) instead of the passphrase.",
    ))
}

fn database_owner_args(command: Command, include_key: bool) -> Command {
    let command = profile_config_args(command)
        .arg(opt("profile", "profile", "id", "Protected datastore profile alias."))
        .arg(opt("datastore", "datastore", "type", "Encrypted datastore: file or mongodb."))
        .arg(opt("data-file", "data-file", "path", "Encrypted local database path."))
        .arg(opt("database", "database", "name", "MongoDB database routing name."))
        .arg(opt(
            "database-collection",
            "database-collection",
            "name",
            "MongoDB database document collection.",
        ))
        .arg(opt(
            "vault-collection",
            "vault-collection",
            "name",
            "MongoDB vault document collection.",
        ))
        .arg(flg(
            "allow-insecure-transport",
            "allow-insecure-transport",
            "Explicitly permit unencrypted transport to a non-local MongoDB (isolated networks only).",
        ));
    if include_key {
        command.arg(opt(
            "key-file",
            "key-file",
            "path",
            "Protected database-owner key file.",
        ))
    } else {
        command
    }
}

fn database_secret_args(command: Command) -> Command {
    command
        .arg(flg(
            "secrets-stdin",
            "secrets-stdin",
            "Read the exact documented secret frames from stdin.",
        ))
        .arg(flg(
            "passphrase-stdin",
            "passphrase-stdin",
            "Alias of --secrets-stdin for compatibility (reads the same frames).",
        ))
        .arg(flg(
            "database-url-stdin",
            "database-url-stdin",
            "Read the MongoDB connection URI as a protected stdin frame.",
        ))
}

fn auth_key_args(command: Command) -> Command {
    profile_config_args(command)
        .arg(opt(
            "profile",
            "profile",
            "id",
            "Protected datastore profile alias.",
        ))
        .arg(flg(
            "allow-insecure-transport",
            "allow-insecure-transport",
            "Explicitly permit unencrypted transport to a non-local MongoDB.",
        ))
        .arg(flg(
            "database-url-stdin",
            "database-url-stdin",
            "Read the MongoDB connection URI as a protected stdin frame.",
        ))
        .arg(opt(
            "key-file",
            "key-file",
            "path",
            "Protected owner-key file path override.",
        ))
        .arg(flg(
            "passphrase-stdin",
            "passphrase-stdin",
            "Read secret frames from standard input (never from an argument).",
        ))
        .arg(option_arg(&JSON))
}

fn key_only_args(command: Command) -> Command {
    profile_config_args(command)
        .arg(opt(
            "profile",
            "profile",
            "id",
            "Protected datastore profile alias.",
        ))
        .arg(flg(
            "allow-insecure-transport",
            "allow-insecure-transport",
            "Explicitly permit unencrypted transport to a non-local MongoDB.",
        ))
        .arg(flg(
            "database-url-stdin",
            "database-url-stdin",
            "Read the MongoDB connection URI as a protected stdin frame.",
        ))
        .arg(option_arg(&defaulted_value(
            "key-file",
            "key-file",
            "path",
            "Protected portable-key file path.",
            "./kavrix.key",
        )))
        .arg(opt(
            "source",
            "source",
            "path",
            "Source protected key-file path.",
        ))
        .arg(flg(
            "passphrase-stdin",
            "passphrase-stdin",
            "Read the key-file passphrase from standard input (never from an argument).",
        ))
        .arg(option_arg(&JSON))
}

fn tui_routing_args(command: Command) -> Command {
    profile_config_args(command).arg(flg(
        "allow-insecure-transport",
        "allow-insecure-transport",
        "Permit non-TLS MongoDB transport for remote hosts on explicitly isolated networks.",
    ))
}

fn apply_template(command: Command, template: OptionTemplate) -> Command {
    match template {
        OptionTemplate::LegacyDatabaseOnly => legacy_database_only_args(command),
        OptionTemplate::LegacyDatabase => legacy_database_args(command),
        OptionTemplate::LegacyKey => legacy_key_args(command),
        OptionTemplate::ProfileSelection => profile_selection_args(command),
        OptionTemplate::StructuredDatabase => structured_database_args(command),
        OptionTemplate::ExecutionRouting => execution_routing_args(command),
        OptionTemplate::TransferRouting => transfer_routing_args(command),
        OptionTemplate::DatabaseOwnerRouting => database_owner_args(command, true),
        OptionTemplate::DatabaseOwnerRoutingNoKey => database_owner_args(command, false),
        OptionTemplate::DatabaseSecrets => database_secret_args(command),
        OptionTemplate::KeyOnly => key_only_args(command),
        OptionTemplate::AuthKey => auth_key_args(command),
        OptionTemplate::ProfileConfig => profile_config_args(command),
        OptionTemplate::TuiRouting => tui_routing_args(command),
    }
}

/// Builds one executable command from its owned shape specification.
pub(crate) fn build_command(spec: &CommandSpec) -> Command {
    let mut command = Command::new(spec.name).about(spec.about).hide(spec.hidden);
    if let Some(usage) = spec.usage {
        command = command.override_usage(usage);
    }
    for positional in spec.positionals {
        command = command.arg(
            Arg::new(positional.name)
                .value_name(positional.name)
                .required(positional.required),
        );
    }
    for template in spec.templates {
        command = apply_template(command, *template);
    }
    for option in spec.options {
        command = command.arg(option_arg(option));
    }
    if let Some(trailing) = spec.trailing {
        command = command.arg(
            Arg::new(trailing.name)
                .value_name(trailing.name)
                .num_args(if trailing.required { 1.. } else { 0.. })
                .trailing_var_arg(true)
                .allow_hyphen_values(true),
        );
    }
    command
}

/// Delegates a parsed command to the feature service selected by its owning command adapter.
pub(crate) fn delegate(
    feature: FeatureArea,
    invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    let service = context.services().service(feature)?;
    service.execute(invocation, context)
}
