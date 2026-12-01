//! Secret-input channel vocabulary.

/// Approved input channels for secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretInputMode {
    /// Interactive masked terminal input.
    MaskedPrompt,
    /// Explicit newline-delimited stdin frames.
    StdinFrames,
    /// Native operating-system keychain integration.
    NativeKeychain,
}
