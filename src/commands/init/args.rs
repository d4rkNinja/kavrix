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
                "Read the key-file passphrase from standard input (never from an argument).",
            ),
            crate::commands::support::value(
                "recovery-file",
                "recovery-file",
                "path",
                "Optional recovery-kit path for scripted file init.",
            ),
            crate::commands::support::flag(
                "legacy",
                "legacy",
                "Create a legacy version-2 single-vault.",
            ),
            crate::commands::support::flag(
                "no-tui",
                "no-tui",
                "Use classic guided line prompts instead of TUI onboarding.",
            ),
            crate::commands::support::flag("json", "json", "Emit machine-readable output."),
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
}
