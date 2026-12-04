//! Outbound clipboard port for authorized secret copies.
//!
//! The credential module owns the contract; platform implementations live in
//! `infrastructure` and are injected by `bootstrap`. Implementations must not
//! persist, log, or transmit the copied value, and cleanup must be best-effort
//! without overwriting unrelated clipboard content.

use crate::modules::credential::domain::CredentialError;
use crate::security::secrets::SecretString;

/// Maximum clipboard auto-clear delay a caller may request.
pub(crate) const MAX_CLIPBOARD_CLEAR_SECONDS: u64 = 600;

/// Copies an authorized plaintext value to the system clipboard.
pub(crate) trait ClipboardPort: Send + Sync {
    /// Places `text` on the OS clipboard. When `clear_after_seconds` is set the
    /// implementation clears the clipboard best-effort after that delay only if
    /// the clipboard still holds the copied value. Returns
    /// [`CredentialError::Unsupported`] where no clipboard integration exists.
    fn copy_text(
        &self,
        text: &SecretString,
        clear_after_seconds: Option<u64>,
    ) -> Result<(), CredentialError>;
}
