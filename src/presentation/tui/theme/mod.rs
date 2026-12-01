//! TUI theme vocabulary inherited from the legacy interaction model.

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
