#![forbid(unsafe_code)]
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]
//! GUI-subsystem entry point for the Kavrix desktop app.
//!
//! The shared `kavrix` binary routes bare invocations to the TUI and owns
//! the CLI command tree; this target exists so the desktop GUI ships as a
//! windowed executable with no console. It composes the same application
//! context through the bootstrap root and launches the desktop launcher —
//! no business logic lives here.

fn main() -> std::process::ExitCode {
    match kavrix::bootstrap::bootstrap().services().desktop_launcher() {
        Ok(launcher) => match launcher.launch() {
            Ok(()) => std::process::ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("Kavrix desktop failed to start: {error}");
                std::process::ExitCode::FAILURE
            }
        },
        Err(error) => {
            eprintln!("Kavrix desktop failed to start: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
