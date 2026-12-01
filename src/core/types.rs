//! Domain-neutral invocation types shared by CLI, services, and tests.

pub mod ids;
pub mod time;

use std::collections::BTreeSet;
use std::fmt;

/// Canonical command path relative to the `kavrix` executable.
///
/// The root invocation is an empty path. Segments are canonical names only;
/// the revised CLI has no aliases.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct CommandPath {
    segments: Vec<String>,
}

impl CommandPath {
    /// Returns the root command path.
    #[must_use]
    pub fn root() -> Self {
        Self::default()
    }

    /// Builds a path from canonical segments.
    #[must_use]
    pub fn from_segments<I, S>(segments: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            segments: segments.into_iter().map(Into::into).collect(),
        }
    }

    /// Canonical segments excluding the program name.
    #[must_use]
    pub fn segments(&self) -> &[String] {
        &self.segments
    }

    /// Whether this is the root invocation.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.segments.is_empty()
    }

    /// Human-readable canonical command including the executable name.
    #[must_use]
    pub fn display_with_program(&self) -> String {
        if self.segments.is_empty() {
            "kavrix".to_owned()
        } else {
            format!("kavrix {}", self.segments.join(" "))
        }
    }

    /// Pushes one canonical segment.
    pub fn push(&mut self, segment: impl Into<String>) {
        self.segments.push(segment.into());
    }
}

impl fmt::Display for CommandPath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.display_with_program())
    }
}

/// Secret-free description of arguments that were present after parsing.
///
/// Phase 1 dispatch does not copy positional or option values into feature
/// invocation metadata. This limits accidental propagation of child-command
/// text while still providing useful service-boundary diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ArgumentPresence {
    keys: BTreeSet<String>,
}

impl ArgumentPresence {
    /// Records one argument key.
    pub fn insert(&mut self, key: impl Into<String>) {
        self.keys.insert(key.into());
    }

    /// Returns the sorted keys present in the invocation.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.keys.iter().map(String::as_str)
    }

    /// Whether no argument keys were recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// Immutable terminal/process capabilities captured for one invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(clippy::struct_excessive_bools)]
pub struct RuntimeEnvironment {
    stdin_is_terminal: bool,
    stdout_is_terminal: bool,
    stderr_is_terminal: bool,
    color_permitted: bool,
}

impl RuntimeEnvironment {
    /// Creates an explicit environment snapshot.
    #[must_use]
    #[allow(clippy::fn_params_excessive_bools)]
    pub fn new(
        stdin_is_terminal: bool,
        stdout_is_terminal: bool,
        stderr_is_terminal: bool,
        color_permitted: bool,
    ) -> Self {
        Self {
            stdin_is_terminal,
            stdout_is_terminal,
            stderr_is_terminal,
            color_permitted,
        }
    }

    /// Conservative non-interactive environment.
    #[must_use]
    pub fn non_interactive() -> Self {
        Self::new(false, false, false, false)
    }

    /// Whether stdin is a terminal.
    #[must_use]
    pub fn stdin_is_terminal(self) -> bool {
        self.stdin_is_terminal
    }

    /// Whether stdout is a terminal.
    #[must_use]
    pub fn stdout_is_terminal(self) -> bool {
        self.stdout_is_terminal
    }

    /// Whether stderr is a terminal.
    #[must_use]
    pub fn stderr_is_terminal(self) -> bool {
        self.stderr_is_terminal
    }

    /// Whether colored terminal output is permitted.
    #[must_use]
    pub fn color_permitted(self) -> bool {
        self.color_permitted
    }
}

#[cfg(test)]
mod tests {
    use super::{ArgumentPresence, CommandPath, RuntimeEnvironment};

    #[test]
    fn command_path_display_is_canonical() {
        assert_eq!(CommandPath::root().display_with_program(), "kavrix");
        assert_eq!(
            CommandPath::from_segments(["db", "vault", "list"]).display_with_program(),
            "kavrix db vault list",
        );
    }

    #[test]
    fn argument_presence_is_sorted_and_secret_free() {
        let mut presence = ArgumentPresence::default();
        presence.insert("json");
        presence.insert("vault");
        assert_eq!(presence.keys().collect::<Vec<_>>(), ["json", "vault"]);
    }

    #[test]
    fn non_interactive_environment_is_conservative() {
        let environment = RuntimeEnvironment::non_interactive();
        assert!(!environment.stdout_is_terminal());
        assert!(!environment.color_permitted());
    }
}
