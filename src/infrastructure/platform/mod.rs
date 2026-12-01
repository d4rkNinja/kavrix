//! Platform capability detection and vocabulary.

/// Operating-system family relevant to protected-file and keychain behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlatformFamily {
    /// Linux or another Unix-like platform not separately enumerated.
    Unix,
    /// Apple macOS.
    MacOs,
    /// Microsoft Windows.
    Windows,
    /// Unrecognized platform; adapters must fail closed when support is required.
    Unknown,
}

impl PlatformFamily {
    /// Detects the compile-time platform family.
    #[must_use]
    pub fn current() -> Self {
        match std::env::consts::OS {
            "macos" => Self::MacOs,
            "windows" => Self::Windows,
            "linux" | "freebsd" | "openbsd" | "netbsd" | "dragonfly" => Self::Unix,
            _ => Self::Unknown,
        }
    }

    /// Whether POSIX mode bits are the primary owner-only enforcement model.
    #[must_use]
    pub fn uses_posix_modes(self) -> bool {
        matches!(self, Self::Unix | Self::MacOs)
    }
}

/// Immutable platform capability snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PlatformCapabilities {
    family: PlatformFamily,
    native_keychain_expected: bool,
}

impl PlatformCapabilities {
    /// Creates a platform capability snapshot.
    #[must_use]
    pub fn new(family: PlatformFamily, native_keychain_expected: bool) -> Self {
        Self {
            family,
            native_keychain_expected,
        }
    }

    /// Detects conservative compile-time capabilities.
    #[must_use]
    pub fn current() -> Self {
        let family = PlatformFamily::current();
        Self::new(
            family,
            matches!(family, PlatformFamily::MacOs | PlatformFamily::Windows),
        )
    }

    /// Operating-system family.
    #[must_use]
    pub fn family(self) -> PlatformFamily {
        self.family
    }

    /// Whether a native keychain integration is expected on this platform.
    #[must_use]
    pub fn native_keychain_expected(self) -> bool {
        self.native_keychain_expected
    }
}

#[cfg(test)]
mod tests {
    use super::PlatformCapabilities;

    #[test]
    fn platform_detection_returns_explicit_family() {
        let capabilities = PlatformCapabilities::current();
        assert!(matches!(
            capabilities.family(),
            super::PlatformFamily::Unix
                | super::PlatformFamily::MacOs
                | super::PlatformFamily::Windows
                | super::PlatformFamily::Unknown,
        ));
    }
}
