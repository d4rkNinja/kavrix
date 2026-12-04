//! OS clipboard adapter.
//!
//! Implements the credential module's [`ClipboardPort`] using `arboard`. The
//! clipboard handle is process-lifetime so X11/Wayland-style owner-selection
//! clipboards keep serving the value after the call returns. Cleanup is
//! best-effort: an optional delayed clear only erases the clipboard when it
//! still holds the value this adapter copied, never unrelated content.
//!
//! The plaintext is never logged, persisted, or included in error text.

use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use arboard::Clipboard;

use crate::modules::credential::clipboard::{ClipboardPort, MAX_CLIPBOARD_CLEAR_SECONDS};
use crate::modules::credential::domain::CredentialError;
use crate::security::secrets::SecretString;

/// Local OS clipboard adapter. Constructed by bootstrap; one shared instance
/// keeps owner-selection clipboards serving copied values.
pub struct LocalClipboard {
    inner: Mutex<Option<Clipboard>>,
}

impl LocalClipboard {
    /// Creates the adapter lazily; the OS clipboard is opened on first use so
    /// headless environments fail closed at copy time, not construction time.
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(None),
        }
    }
}

impl Default for LocalClipboard {
    fn default() -> Self {
        Self::new()
    }
}

impl ClipboardPort for LocalClipboard {
    fn copy_text(
        &self,
        text: &SecretString,
        clear_after_seconds: Option<u64>,
    ) -> Result<(), CredentialError> {
        if clear_after_seconds
            .is_some_and(|seconds| seconds == 0 || seconds > MAX_CLIPBOARD_CLEAR_SECONDS)
        {
            return Err(CredentialError::Validation(
                "clipboard auto-clear delay is outside bounds".into(),
            ));
        }
        let mut guard = self.inner.lock().map_err(|_| CredentialError::Internal)?;
        if guard.is_none() {
            *guard = Some(Clipboard::new().map_err(|_| CredentialError::Unsupported)?);
        }
        let clipboard = guard.as_mut().ok_or(CredentialError::Internal)?;
        clipboard
            .set_text(text.expose_secret().to_owned())
            .map_err(|_| CredentialError::Internal)?;
        drop(guard);
        if let Some(seconds) = clear_after_seconds {
            let expected = text.clone_secret();
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(seconds));
                let Ok(mut clipboard) = Clipboard::new() else {
                    return;
                };
                if let Ok(current) = clipboard.get_text()
                    && current == expected.expose_secret()
                {
                    let _ = clipboard.clear();
                }
            });
        }
        Ok(())
    }
}
