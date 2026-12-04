//! Terminal interaction boundary for guided onboarding.
//!
//! Visible prompts collect only non-secret routing/metadata. Passphrases and
//! MongoDB URIs use dialoguer's masked terminal input and are moved directly
//! into zeroizing secret containers.

use std::io::Write as _;

use dialoguer::{Input, Password};

use crate::security::secrets::SecretString;
use crate::shared::validation::is_terminal_safe_text;

/// Returns a prompt default only when it is safe to render verbatim on a
/// terminal. Control-bearing defaults are rejected rather than escaped because
/// accepting the escaped rendering as the real value would silently change the
/// path or metadata being collected.
pub(crate) fn safe_prompt_default(default: Option<&str>) -> Option<&str> {
    default.filter(|value| is_terminal_safe_text(value))
}

/// Terminal interaction failure containing no user input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TerminalError {
    Cancelled,
    Unavailable,
    Io,
}

impl TerminalError {
    pub(crate) const fn message(self) -> &'static str {
        match self {
            Self::Cancelled => "Onboarding was cancelled before initialization.",
            Self::Unavailable => {
                "A terminal is required for guided onboarding; use --json --non-interactive with protected stdin frames instead."
            }
            Self::Io => "Terminal input or output failed during guided onboarding.",
        }
    }
}

/// Narrow terminal interaction surface. The trait is a genuine substitution
/// boundary for terminal capabilities and adapter tests; it is not a business
/// service abstraction.
pub(crate) trait TerminalInteraction {
    fn write_line(&mut self, text: &str) -> Result<(), TerminalError>;

    fn visible_line(
        &mut self,
        prompt: &str,
        default: Option<&str>,
        allow_empty: bool,
    ) -> Result<String, TerminalError>;

    fn secret_line(&mut self, prompt: &str) -> Result<SecretString, TerminalError>;
}

/// Production stderr terminal using dialoguer.
pub(crate) struct DialoguerTerminal;

impl DialoguerTerminal {
    pub(crate) const fn new() -> Self {
        Self
    }
}

impl TerminalInteraction for DialoguerTerminal {
    fn write_line(&mut self, text: &str) -> Result<(), TerminalError> {
        let mut stderr = std::io::stderr().lock();
        writeln!(stderr, "{text}").map_err(|_| TerminalError::Io)
    }

    fn visible_line(
        &mut self,
        prompt: &str,
        default: Option<&str>,
        allow_empty: bool,
    ) -> Result<String, TerminalError> {
        let mut input = Input::<String>::new()
            .with_prompt(prompt)
            .report(false)
            .allow_empty(allow_empty);
        if let Some(default) = safe_prompt_default(default) {
            input = input.default(default.to_owned());
        }
        input.interact().map_err(map_dialoguer_error)
    }

    fn secret_line(&mut self, prompt: &str) -> Result<SecretString, TerminalError> {
        let raw = Password::new()
            .with_prompt(prompt)
            .report(false)
            .allow_empty_password(true)
            .interact()
            .map_err(map_dialoguer_error)?;
        // Moving the String avoids an additional adapter-owned copy. Residual
        // terminal/library copies are documented residual secret-input risk.
        Ok(SecretString::new(raw))
    }
}

fn map_dialoguer_error(error: dialoguer::Error) -> TerminalError {
    let io = std::io::Error::from(error);
    match io.kind() {
        std::io::ErrorKind::NotConnected => TerminalError::Unavailable,
        std::io::ErrorKind::Interrupted => TerminalError::Cancelled,
        _ => TerminalError::Io,
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::collections::VecDeque;

    use super::{TerminalError, TerminalInteraction, safe_prompt_default};
    use crate::security::secrets::SecretString;

    /// Scripted terminal for adapter tests. It never touches the host terminal,
    /// home directory, config directory, or filesystem.
    pub(crate) struct ScriptedTerminal {
        visible_inputs: VecDeque<String>,
        secret_inputs: VecDeque<String>,
        written: Vec<String>,
        fail_writes: bool,
    }

    impl ScriptedTerminal {
        pub(crate) fn new(
            visible_inputs: impl IntoIterator<Item = impl Into<String>>,
            secret_inputs: impl IntoIterator<Item = impl Into<String>>,
        ) -> Self {
            Self {
                visible_inputs: visible_inputs.into_iter().map(Into::into).collect(),
                secret_inputs: secret_inputs.into_iter().map(Into::into).collect(),
                written: Vec::new(),
                fail_writes: false,
            }
        }

        pub(crate) fn written_text(&self) -> String {
            self.written.join("\n")
        }
    }

    impl TerminalInteraction for ScriptedTerminal {
        fn write_line(&mut self, text: &str) -> Result<(), TerminalError> {
            if self.fail_writes {
                return Err(TerminalError::Io);
            }
            self.written.push(text.to_owned());
            Ok(())
        }

        fn visible_line(
            &mut self,
            _prompt: &str,
            default: Option<&str>,
            allow_empty: bool,
        ) -> Result<String, TerminalError> {
            let value = self.visible_inputs.pop_front().ok_or(TerminalError::Io)?;
            if value.is_empty() {
                if let Some(default) = safe_prompt_default(default) {
                    return Ok(default.to_owned());
                }
                if !allow_empty {
                    return Err(TerminalError::Io);
                }
            }
            Ok(value)
        }

        fn secret_line(&mut self, _prompt: &str) -> Result<SecretString, TerminalError> {
            self.secret_inputs
                .pop_front()
                .map(SecretString::new)
                .ok_or(TerminalError::Io)
        }
    }

    #[test]
    fn prompt_defaults_are_rejected_when_control_bearing() {
        assert_eq!(
            safe_prompt_default(Some("safe-default")),
            Some("safe-default")
        );
        assert_eq!(safe_prompt_default(Some("bad\u{1b}[2K")), None);
        assert_eq!(safe_prompt_default(Some("bad\u{85}")), None);
        assert_eq!(safe_prompt_default(None), None);
    }
}
