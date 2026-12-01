//! Process argument input owned by the centralized CLI boundary.

use std::ffi::OsString;

/// Immutable process argument vector including argv[0].
#[derive(Debug, Clone)]
pub(crate) struct ProcessArgs {
    argv: Vec<OsString>,
}

impl ProcessArgs {
    /// Captures process arguments supplied by the executable entry point.
    pub(crate) fn new(argv: impl IntoIterator<Item = OsString>) -> Self {
        Self {
            argv: argv.into_iter().collect(),
        }
    }

    /// Whether argv contains only the executable name.
    pub(crate) fn is_bare(&self) -> bool {
        self.argv.len() <= 1
    }

    /// Arguments passed to clap.
    pub(crate) fn argv(&self) -> &[OsString] {
        &self.argv
    }
}
