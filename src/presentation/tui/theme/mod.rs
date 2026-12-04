//! TUI theme vocabulary inherited from the legacy interaction model.

use ratatui::style::Color;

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

/// Resolved concrete palette for one TUI session.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Theme {
    /// Accent color for titles, selections, and highlights.
    pub(crate) accent: Color,
    /// Primary text color.
    pub(crate) text: Color,
    /// Dimmed secondary text color.
    pub(crate) dim: Color,
    /// Error/destructive indicator color.
    pub(crate) danger: Color,
    /// Whether printable-ASCII borders are forced.
    pub(crate) ascii: bool,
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
                ascii,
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
            text: Color::White,
            dim: Color::DarkGray,
            danger: Color::Red,
            ascii,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ThemeId;

    #[test]
    fn legacy_theme_ids_parse() {
        assert_eq!(ThemeId::parse("gold"), Some(ThemeId::Gold));
        assert_eq!(ThemeId::parse("violet"), Some(ThemeId::Violet));
        assert_eq!(ThemeId::parse("neon"), None);
    }
}
