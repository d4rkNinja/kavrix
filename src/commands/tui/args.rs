//! Argument shape for `kavrix tui`.

use clap::Command;

pub(crate) const SPEC: crate::commands::support::CommandSpec =
    crate::commands::support::CommandSpec {
        name: "tui",
        about: "Open the interactive Kavrix TUI. Secrets stay masked until explicit reveal.",
        hidden: false,
        positionals: &[],
        templates: &[crate::commands::support::OptionTemplate::TuiRouting],
        options: &[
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
            crate::commands::support::flag(
                "no-splash",
                "no-splash",
                "Skip the startup splash screen.",
            ),
            crate::commands::support::flag(
                "no-mouse",
                "no-mouse",
                "Use keyboard navigation and native terminal selection.",
            ),
            crate::commands::support::value(
                "theme",
                "theme",
                "id",
                "TUI color theme: gold, ocean, magma, forest, violet.",
            ),
        ],
        trailing: None,
        usage: None,
    };

/// Builds this command's clap shape for the centralized parser.
pub(crate) fn command() -> Command {
    crate::commands::support::build_command(&SPEC)
}
