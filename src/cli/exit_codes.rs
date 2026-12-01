//! Process exit-code conversion boundaries.

/// Converts a stable application exit code into the process type.
pub(crate) fn process_exit(code: u8) -> std::process::ExitCode {
    std::process::ExitCode::from(code)
}
