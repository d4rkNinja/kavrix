//! TUI theme vocabulary inherited from the legacy interaction model.
//!
//! Every screen renders through the semantic styles and glyphs defined here.
//! Screens never construct literal colors: a theme, the ASCII accessibility
//! mode, and the no-color mode all resolve to the same vocabulary.

use ratatui::style::{Color, Modifier, Style};

/// Legacy-compatible named terminal themes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ThemeId {
    /// Gold theme; default on non-Windows platforms.
    Gold,
    /// Ocean theme; default on Windows.
    Ocean,
    /// Magma theme.
    Magma,
    /// Forest theme.
    Forest,
    /// Violet theme.
    Violet,
}

impl ThemeId {
    /// Platform default: gold on non-Windows, ocean on Windows.
    #[must_use]
    pub(crate) const fn default_platform() -> Self {
        if cfg!(target_os = "windows") {
            Self::Ocean
        } else {
            Self::Gold
        }
    }

    /// Parses the legacy theme identifier accepted by `--theme`.
    #[must_use]
    pub(crate) fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "gold" => Self::Gold,
            "ocean" => Self::Ocean,
            "magma" => Self::Magma,
            "forest" => Self::Forest,
            "violet" => Self::Violet,
            _ => return None,
        })
    }
}

/// Structural markers with an ASCII fallback.
///
/// The markers carry meaning on their own (`>` selection, `!` sensitive,
/// `*` active) so every state stays readable with color disabled. Nerd Font
/// glyphs are never required: the default set is plain Unicode punctuation
/// and the ASCII set is printable ASCII.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Glyphs {
    /// Expanded tree branch.
    pub(crate) expanded: &'static str,
    /// Collapsed tree branch.
    pub(crate) collapsed: &'static str,
    /// Selected row marker.
    pub(crate) selected: &'static str,
    /// Unselected row marker (same width as `selected`).
    pub(crate) idle: &'static str,
    /// Blockquote marker in the Markdown preview.
    pub(crate) quote: &'static str,
    /// Pinned-note marker.
    pub(crate) pin: &'static str,
    /// Sensitive-note marker.
    pub(crate) sensitive: &'static str,
    /// Credential-attached-note marker.
    pub(crate) linked: &'static str,
    /// Unsaved-changes marker.
    pub(crate) dirty: &'static str,
}

impl Glyphs {
    const ASCII: Self = Self {
        expanded: "v ",
        collapsed: "> ",
        selected: "> ",
        idle: "  ",
        quote: "> ",
        pin: "P ",
        sensitive: "! ",
        linked: "@ ",
        dirty: "*",
    };

    const UNICODE: Self = Self {
        expanded: "▾ ",
        collapsed: "▸ ",
        selected: "▸ ",
        idle: "  ",
        quote: "▌ ",
        pin: "P ",
        sensitive: "! ",
        linked: "@ ",
        dirty: "●",
    };
}

/// Resolved concrete palette for one TUI session.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Theme {
    /// Accent color for titles, selections, and highlights.
    pub(crate) accent: Color,
    /// Primary text color. `Reset` preserves the operator's terminal foreground
    /// instead of forcing white on light terminal backgrounds.
    pub(crate) text: Color,
    /// Dimmed secondary text color. `Reset` plus [`Modifier::DIM`] keeps
    /// secondary text readable on both light and dark terminals.
    pub(crate) dim: Color,
    /// Error/destructive indicator color.
    pub(crate) danger: Color,
    /// Non-error affirmative indicator color.
    pub(crate) success: Color,
    /// Whether printable-ASCII borders and markers are forced.
    pub(crate) ascii: bool,
    /// Whether ANSI color is permitted.
    pub(crate) color: bool,
}

impl Theme {
    /// Resolves the palette for the requested theme and accessibility flags.
    #[must_use]
    pub(crate) fn resolve(id: ThemeId, ascii: bool, color: bool) -> Self {
        if !color {
            return Self {
                accent: Color::Reset,
                text: Color::Reset,
                dim: Color::Reset,
                danger: Color::Reset,
                success: Color::Reset,
                ascii,
                color,
            };
        }
        let accent = match id {
            ThemeId::Gold => Color::Yellow,
            ThemeId::Ocean => Color::Cyan,
            ThemeId::Magma => Color::LightRed,
            ThemeId::Forest => Color::Green,
            ThemeId::Violet => Color::Magenta,
        };
        Self {
            accent,
            text: Color::Reset,
            dim: Color::Reset,
            danger: Color::Red,
            success: Color::Green,
            ascii,
            color,
        }
    }

    /// Structural markers for this accessibility mode.
    #[must_use]
    pub(crate) const fn glyphs(self) -> Glyphs {
        if self.ascii {
            Glyphs::ASCII
        } else {
            Glyphs::UNICODE
        }
    }

    /// Screen or overlay title: accent, bold.
    #[must_use]
    pub(crate) fn title(self) -> Style {
        Style::default()
            .fg(self.accent)
            .add_modifier(Modifier::BOLD)
    }

    /// Section heading: primary text, bold.
    #[must_use]
    pub(crate) fn heading(self) -> Style {
        Style::default().fg(self.text).add_modifier(Modifier::BOLD)
    }

    /// Default body text.
    #[must_use]
    pub(crate) fn body(self) -> Style {
        Style::default().fg(self.text)
    }

    /// Secondary hints and metadata. Dim intensity, not a fixed gray, keeps
    /// secondary text readable on both light and dark terminal backgrounds.
    #[must_use]
    pub(crate) fn hint(self) -> Style {
        Style::default().fg(self.dim).add_modifier(Modifier::DIM)
    }

    /// Selected row: accent plus bold, and reverse video when color is off so
    /// selection never depends on color alone.
    #[must_use]
    pub(crate) fn selection(self) -> Style {
        let style = Style::default()
            .fg(self.accent)
            .add_modifier(Modifier::BOLD);
        if self.color {
            style
        } else {
            style.add_modifier(Modifier::REVERSED)
        }
    }

    /// Error/destructive text. Without color it stays bold and every call
    /// site pairs it with the `!` marker or an explicit word.
    #[must_use]
    pub(crate) fn danger_style(self) -> Style {
        Style::default()
            .fg(self.danger)
            .add_modifier(Modifier::BOLD)
    }

    /// Success/affirmative text. Call sites pair it with an explicit word.
    #[must_use]
    pub(crate) fn success_style(self) -> Style {
        if self.color {
            Style::default().fg(self.success)
        } else {
            Style::default()
        }
    }

    /// Pane or overlay border: accent when focused, dim otherwise. Without
    /// color the focused border is bold instead.
    #[must_use]
    pub(crate) fn border(self, focused: bool) -> Style {
        if focused {
            if self.color {
                Style::default().fg(self.accent)
            } else {
                Style::default().add_modifier(Modifier::BOLD)
            }
        } else {
            Style::default().fg(self.dim)
        }
    }

    /// Active/inactive indicator text used by the mode bar.
    #[must_use]
    pub(crate) fn indicator(self, active: bool) -> Style {
        if active { self.title() } else { self.hint() }
    }
}

#[cfg(test)]
mod tests {
    use ratatui::style::{Color, Modifier, Style};

    use super::{Theme, ThemeId};

    #[test]
    fn legacy_theme_ids_parse() {
        assert_eq!(ThemeId::parse("gold"), Some(ThemeId::Gold));
        assert_eq!(ThemeId::parse("violet"), Some(ThemeId::Violet));
        assert_eq!(ThemeId::parse("neon"), None);
    }

    #[test]
    fn every_theme_resolves_a_distinct_accent() {
        let accents: Vec<Color> = [
            ThemeId::Gold,
            ThemeId::Ocean,
            ThemeId::Magma,
            ThemeId::Forest,
            ThemeId::Violet,
        ]
        .into_iter()
        .map(|id| Theme::resolve(id, false, true).accent)
        .collect();
        assert_eq!(accents.len(), 5);
        for (index, accent) in accents.iter().enumerate() {
            assert!(
                !accents[..index].contains(accent),
                "each theme id must map to a distinct accent"
            );
        }
    }

    #[test]
    fn ascii_flag_is_carried_into_glyphs() {
        let unicode = Theme::resolve(ThemeId::Gold, false, true).glyphs();
        assert_eq!(unicode.expanded, "▾ ");
        assert_eq!(unicode.selected, "▸ ");

        let ascii = Theme::resolve(ThemeId::Gold, true, true).glyphs();
        assert_eq!(ascii.expanded, "v ");
        assert_eq!(ascii.selected, "> ");
        for glyph in [
            ascii.expanded,
            ascii.collapsed,
            ascii.selected,
            ascii.idle,
            ascii.quote,
            ascii.pin,
            ascii.sensitive,
            ascii.linked,
        ] {
            assert!(
                glyph.is_ascii(),
                "ASCII mode must only emit printable ASCII, got {glyph:?}"
            );
        }
    }

    #[test]
    fn no_color_mode_uses_reset_and_modifiers() {
        let theme = Theme::resolve(ThemeId::Ocean, false, false);
        assert_eq!(theme.accent, Color::Reset);
        assert_eq!(theme.text, Color::Reset);
        assert_eq!(theme.dim, Color::Reset);
        assert_eq!(theme.danger, Color::Reset);
        assert_eq!(theme.success, Color::Reset);
        assert!(!theme.color);

        assert_eq!(
            theme.selection(),
            Style::default()
                .fg(Color::Reset)
                .add_modifier(Modifier::BOLD | Modifier::REVERSED),
            "selection must stay distinguishable without color"
        );
        assert!(
            theme.danger_style().add_modifier.contains(Modifier::BOLD),
            "danger must stay distinguishable without color"
        );
        assert!(
            theme.border(true).add_modifier.contains(Modifier::BOLD),
            "focused borders must stay distinguishable without color"
        );
        assert_eq!(theme.border(false), Style::default().fg(Color::Reset));
    }

    #[test]
    fn color_mode_uses_palette_without_reverse_video() {
        let theme = Theme::resolve(ThemeId::Forest, true, true);
        assert_eq!(theme.accent, Color::Green);
        assert_eq!(theme.success, Color::Green);
        let selection = theme.selection();
        assert_eq!(selection.fg, Some(Color::Green));
        assert!(!selection.add_modifier.contains(Modifier::REVERSED));
        assert_eq!(theme.border(true).fg, Some(Color::Green));
        assert_eq!(theme.border(false).fg, Some(Color::Reset));
        assert_eq!(theme.hint().fg, Some(Color::Reset));
        assert!(
            theme.hint().add_modifier.contains(Modifier::DIM),
            "secondary text must stay distinguishable without forcing a dark-terminal gray"
        );
        assert_eq!(
            theme.body().fg,
            Some(Color::Reset),
            "body text must preserve the terminal's own foreground"
        );
    }
}
