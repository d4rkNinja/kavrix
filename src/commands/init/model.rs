//! Interface model for `kavrix init`.
//!
//! These types describe only command-line representation and adapter transport.
//! The onboarding service remains authoritative for validation and initialization.

use clap::ArgMatches;
use clap::parser::ValueSource;

use crate::core::errors::AppError;
use crate::shared::paths::ProtectedPathBuf;

/// Storage selected at the command-line boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum StorageKind {
    /// Local encrypted container (`file` is the legacy CLI spelling).
    Local,
    /// User-managed zero-knowledge MongoDB storage.
    MongoDb,
}

impl StorageKind {
    /// Stable contract spelling used in output.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::MongoDb => "mongodb",
        }
    }
}

/// Boolean command flags grouped so the routing options remain readable.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub(crate) struct InitFlags {
    pub(crate) legacy: bool,
    pub(crate) no_tui: bool,
    pub(crate) json: bool,
    pub(crate) non_interactive: bool,
    pub(crate) ascii: bool,
    pub(crate) color: bool,
    pub(crate) no_color: bool,
    pub(crate) no_splash: bool,
    pub(crate) no_mouse: bool,
    pub(crate) passphrase_stdin: bool,
    pub(crate) database_url_stdin: bool,
    pub(crate) allow_insecure_transport: bool,
}

/// Secret-free options parsed from command-line arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct InitCliOptions {
    pub(crate) storage: Option<StorageKind>,
    pub(crate) data_file: Option<String>,
    pub(crate) key_file: Option<String>,
    pub(crate) recovery_file: Option<String>,
    pub(crate) profile_id: Option<String>,
    pub(crate) config_dir: Option<String>,
    pub(crate) vault_name: Option<String>,
    pub(crate) database: Option<String>,
    pub(crate) database_collection: Option<String>,
    pub(crate) vault_collection: Option<String>,
    pub(crate) flags: InitFlags,
}

impl InitCliOptions {
    /// Maps clap values into a secret-free adapter model. Only explicit values
    /// are copied; clap compatibility defaults remain distinguishable so the
    /// service can own product defaults.
    pub(crate) fn from_matches(matches: &ArgMatches) -> Result<Self, AppError> {
        let storage = explicit_value(matches, "datastore").map(|value| match value.as_str() {
            "mongodb" => StorageKind::MongoDb,
            "file" | "local" => StorageKind::Local,
            _ => unreachable!("clap restricts --datastore to file, local, or mongodb"),
        });

        let legacy_vault_name = explicit_value(matches, "vault");
        let explicit_vault_name = explicit_value(matches, "vault-name");
        if legacy_vault_name.is_some() && explicit_vault_name.is_some() {
            return Err(AppError::usage(
                "Use either --vault or --vault-name for the first vault name, not both.",
            ));
        }

        let legacy_collection = explicit_value(matches, "collection");
        let explicit_vault_collection = explicit_value(matches, "vault-collection");
        if legacy_collection.is_some() && explicit_vault_collection.is_some() {
            return Err(AppError::usage(
                "Use either --collection or --vault-collection for the MongoDB vault collection, not both.",
            ));
        }

        let config_dir = explicit_value(matches, "config-dir")
            .or_else(|| explicit_value(matches, "profile-config-dir"));

        let options = Self {
            storage,
            data_file: explicit_value(matches, "data-file"),
            key_file: explicit_value(matches, "key-file"),
            recovery_file: explicit_value(matches, "recovery-file"),
            profile_id: explicit_value(matches, "profile"),
            config_dir,
            vault_name: explicit_vault_name.or(legacy_vault_name),
            database: explicit_value(matches, "database"),
            database_collection: explicit_value(matches, "database-collection"),
            vault_collection: explicit_vault_collection.or(legacy_collection),
            flags: InitFlags {
                legacy: matches.get_flag("legacy"),
                no_tui: matches.get_flag("no-tui"),
                json: matches.get_flag("json"),
                non_interactive: matches.get_flag("non-interactive"),
                ascii: matches.get_flag("ascii"),
                color: matches.get_flag("color"),
                no_color: matches.get_flag("no-color"),
                no_splash: matches.get_flag("no-splash"),
                no_mouse: matches.get_flag("no-mouse"),
                passphrase_stdin: matches.get_flag("passphrase-stdin"),
                database_url_stdin: matches.get_flag("database-url-stdin"),
                allow_insecure_transport: matches.get_flag("allow-insecure-transport"),
            },
        };
        options.validate_path_shape()?;
        Ok(options)
    }

    /// Returns the storage selection, applying the local-first interface default.
    pub(crate) fn storage_or_default(&self) -> StorageKind {
        self.storage.unwrap_or(StorageKind::Local)
    }

    /// Validates routing combinations that are interface-shape decisions rather
    /// than onboarding business rules.
    pub(crate) fn validate_routing_shape(&self) -> Result<(), AppError> {
        if self.flags.non_interactive && !self.flags.json {
            return Err(AppError::usage(
                "--non-interactive requires --json so success and errors remain machine-readable.",
            ));
        }

        match self.storage_or_default() {
            StorageKind::Local => {
                if self.flags.database_url_stdin {
                    return Err(AppError::usage(
                        "--database-url-stdin requires --datastore mongodb.",
                    ));
                }
                if self.database.is_some()
                    || self.database_collection.is_some()
                    || self.vault_collection.is_some()
                {
                    return Err(AppError::usage(
                        "MongoDB database and collection options require --datastore mongodb.",
                    ));
                }
                if self.flags.allow_insecure_transport {
                    return Err(AppError::usage(
                        "--allow-insecure-transport requires --datastore mongodb.",
                    ));
                }
            }
            StorageKind::MongoDb => {
                if self.data_file.is_some() {
                    return Err(AppError::usage(
                        "--data-file requires local encrypted file storage.",
                    ));
                }
                if self.flags.non_interactive && !self.flags.database_url_stdin {
                    return Err(AppError::usage(
                        "Non-interactive MongoDB onboarding requires --database-url-stdin as the approved secret input channel.",
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_path_shape(&self) -> Result<(), AppError> {
        for (field, value) in [
            ("--data-file", self.data_file.as_deref()),
            ("--key-file", self.key_file.as_deref()),
            ("--recovery-file", self.recovery_file.as_deref()),
            ("--config-dir", self.config_dir.as_deref()),
        ] {
            if let Some(value) = value {
                ProtectedPathBuf::new(value).map_err(|error| {
                    AppError::usage(format!("{field} is not a valid protected path: {error}."))
                })?;
            }
        }
        Ok(())
    }
}

fn explicit_value(matches: &ArgMatches, id: &str) -> Option<String> {
    if matches.value_source(id) != Some(ValueSource::CommandLine) {
        return None;
    }
    matches.get_one::<String>(id).cloned()
}

#[cfg(test)]
mod tests {
    use super::{InitCliOptions, StorageKind};
    use crate::commands::init::args::command;

    fn parse(words: &[&str]) -> clap::ArgMatches {
        let mut argv = vec!["init"];
        argv.extend_from_slice(words);
        command()
            .try_get_matches_from(argv)
            .expect("valid arguments")
    }

    #[test]
    fn compatibility_defaults_are_not_copied_as_explicit_service_values() {
        let options = InitCliOptions::from_matches(&parse(&[])).expect("valid options");
        assert_eq!(options.key_file, None);
        assert_eq!(options.vault_name, None);
        assert_eq!(options.vault_collection, None);
        assert_eq!(options.storage_or_default(), StorageKind::Local);
    }

    #[test]
    fn legacy_vault_and_collection_spellings_map_when_explicit() {
        let options = InitCliOptions::from_matches(&parse(&[
            "--datastore",
            "mongodb",
            "--vault",
            "Legacy name",
            "--collection",
            "vaults",
        ]))
        .expect("valid options");
        assert_eq!(options.vault_name.as_deref(), Some("Legacy name"));
        assert_eq!(options.vault_collection.as_deref(), Some("vaults"));
    }

    #[test]
    fn synonymous_vault_options_are_rejected() {
        let error =
            InitCliOptions::from_matches(&parse(&["--vault", "one", "--vault-name", "two"]))
                .expect_err("ambiguous vault names must fail");
        assert!(error.message().contains("not both"));
    }

    #[test]
    fn mongodb_options_do_not_silently_override_local_default() {
        let options =
            InitCliOptions::from_matches(&parse(&["--database", "example"])).expect("valid parse");
        let error = options
            .validate_routing_shape()
            .expect_err("must fail closed");
        assert!(error.message().contains("--datastore mongodb"));
    }

    #[test]
    fn non_interactive_requires_json() {
        let options =
            InitCliOptions::from_matches(&parse(&["--non-interactive"])).expect("valid parse");
        let error = options
            .validate_routing_shape()
            .expect_err("must require json");
        assert!(error.message().contains("requires --json"));
    }

    #[test]
    fn control_bearing_path_is_rejected_as_interface_shape() {
        let matches = command()
            .try_get_matches_from(["init", "--key-file", "bad\npath"])
            .expect("clap accepts arbitrary unicode");
        assert!(InitCliOptions::from_matches(&matches).is_err());
    }
}
