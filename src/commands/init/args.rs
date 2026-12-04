//! Argument shape for `kavrix init`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "init",
        about: "Set up your first encrypted vault.",
        hidden: false,
        positionals: &[],
        templates: &[
            crate::commands::support::OptionTemplate::LegacyDatabaseOnly,
            crate::commands::support::OptionTemplate::ProfileSelection,
            crate::commands::support::OptionTemplate::LegacyKey,
        ],
        options: &[
            crate::commands::support::flag(
                "passphrase-stdin",
                "passphrase-stdin",
                "Read onboarding passphrases from the exact protected stdin frames (never from arguments).",
            ),
            crate::commands::support::value(
                "recovery-file",
                "recovery-file",
                "path",
                "Protected recovery-kit path.",
            ),
            crate::commands::support::flag(
                "legacy",
                "legacy",
                "Request legacy version-2 single-vault initialization (not implemented by the Rust onboarding service).",
            ),
            crate::commands::support::flag(
                "no-tui",
                "no-tui",
                "Use guided line prompts instead of a full-screen terminal interface.",
            ),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
            crate::commands::support::flag(
                "non-interactive",
                "non-interactive",
                "Disable every prompt and require --json plus exact protected stdin frames.",
            ),
            crate::commands::support::value(
                "vault-name",
                "vault-name",
                "name",
                "Display name for the first vault (defaults to the onboarding service default).",
            ),
            crate::commands::support::value(
                "database-collection",
                "database-collection",
                "name",
                "Advanced MongoDB database-document collection name.",
            ),
            crate::commands::support::value(
                "vault-collection",
                "vault-collection",
                "name",
                "Advanced MongoDB vault-document collection name.",
            ),
            crate::commands::support::flag(
                "ascii",
                "ascii",
                "Force printable ASCII borders and glyphs.",
            ),
            crate::commands::support::flag(
                "color",
                "color",
                "Force color when the terminal supports it.",
            ),
            crate::commands::support::flag("no-color", "no-color", "Disable ANSI color."),
            crate::commands::support::flag("no-splash", "no-splash", "Skip the startup splash."),
            crate::commands::support::flag(
                "no-mouse",
                "no-mouse",
                "Use keyboard navigation and native terminal selection.",
            ),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
        .long_about(
            "Set up your first encrypted vault. Interactive use is guided and defaults to local encrypted storage. \
             Non-interactive use requires --json (optionally --non-interactive) and exact newline stdin frames: \
             passphrase, passphrase confirmation, recovery passphrase, recovery passphrase confirmation. \
             For MongoDB, --database-url-stdin prepends the MongoDB URL frame. Secrets are never accepted as arguments.",
        )
        .mut_arg("datastore", |arg| {
            arg.value_parser(["file", "local", "mongodb"]).hide_possible_values(false)
        })
        .mut_arg("key-file", |arg| {
            arg.help("Protected portable-key file path (defaults to the platform onboarding location).")
                .hide_default_value(true)
        })
        .mut_arg("vault", |arg| {
            arg.help("Compatibility alias for the first vault display name; prefer --vault-name.")
                .value_name("name")
                .hide_default_value(true)
        })
        .mut_arg("database-url-stdin", |arg| arg.hide(true))
        .mut_arg("database", |arg| arg.hide(true))
        .mut_arg("collection", |arg| arg.hide(true))
        .mut_arg("database-collection", |arg| arg.hide(true))
        .mut_arg("vault-collection", |arg| arg.hide(true))
        .mut_arg("allow-insecure-transport", |arg| arg.hide(true))
        .mut_arg("color", |arg| arg.conflicts_with("no-color"))
}

#[cfg(test)]
mod tests {
    use super::command;

    #[test]
    fn exposes_scripting_and_vault_metadata_options() {
        let matches = command()
            .try_get_matches_from([
                "init",
                "--json",
                "--non-interactive",
                "--vault-name",
                "Work",
                "--recovery-file",
                "target/kavrix-test-tmp/example.recovery",
            ])
            .expect("valid init arguments");

        assert!(matches.get_flag("json"));
        assert!(matches.get_flag("non-interactive"));
        assert_eq!(
            matches.get_one::<String>("vault-name").map(String::as_str),
            Some("Work")
        );
    }

    #[test]
    fn mongodb_advanced_options_are_accepted_but_hidden() {
        let matches = command()
            .try_get_matches_from([
                "init",
                "--datastore",
                "mongodb",
                "--database",
                "kavrix",
                "--database-collection",
                "databases",
                "--vault-collection",
                "vaults",
                "--database-url-stdin",
                "--allow-insecure-transport",
            ])
            .expect("valid advanced MongoDB arguments");
        assert_eq!(
            matches.get_one::<String>("datastore").map(String::as_str),
            Some("mongodb")
        );
        assert!(matches.get_flag("database-url-stdin"));

        let built = command();
        for id in [
            "database",
            "collection",
            "database-collection",
            "vault-collection",
            "database-url-stdin",
            "allow-insecure-transport",
        ] {
            let argument = built
                .get_arguments()
                .find(|argument| argument.get_id() == id)
                .expect("advanced argument is registered");
            assert!(argument.is_hide_set(), "{id} should be hidden");
        }
    }

    #[test]
    fn color_flags_conflict() {
        assert!(
            command()
                .try_get_matches_from(["init", "--color", "--no-color"])
                .is_err()
        );
    }
}
