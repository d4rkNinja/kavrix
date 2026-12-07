//! Signal-backed cancellation for one CLI initialization invocation.
//!
//! The first SIGINT/SIGTERM arms the shared service cancellation token. A
//! second termination signal performs the conventional abrupt process exit so
//! the operator is not trapped if a storage or cryptographic operation cannot
//! reach a stage checkpoint. Registrations are intentionally process-lifetime
//! scoped: `kavrix` executes one command and then exits, and `signal-hook`'s
//! unregistration API does not restore the prior/default process handler.

#[cfg(unix)]
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};

use crate::commands::init::backend::BackendError;
#[cfg(unix)]
use crate::commands::init::backend::BackendErrorCategory;
#[cfg(unix)]
use crate::modules::onboarding::service::CancellationToken;

/// Unix cancellation token backed by process signal registration.
#[cfg(unix)]
pub(crate) struct SignalCancellation {
    cancelled: Arc<AtomicBool>,
    // The IDs are retained to make the registration ownership explicit. They
    // are not unregistered on drop because doing so would leave the process
    // ignoring these signals rather than restoring their previous handlers.
    _registrations: [signal_hook::SigId; 4],
}

#[cfg(unix)]
impl CancellationToken for SignalCancellation {
    fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

/// Installs scoped Unix SIGINT/SIGTERM cancellation for the initialization
/// stage. Registration failure is fail-closed before artifact creation.
#[cfg(unix)]
pub(crate) fn installation_cancellation() -> Result<SignalCancellation, BackendError> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let registration_error = || {
        BackendError::new(
            BackendErrorCategory::Internal,
            "initialization cancellation could not be installed; initialization was not attempted",
        )
    };

    // Conditional abrupt exits are registered before the flag actions because
    // signal-hook invokes same-signal actions in registration order. The first
    // signal only sets the flag; a repeated signal exits with the conventional
    // 128+signal status instead of leaving the operator without an escape.
    let interrupt_exit = signal_hook::flag::register_conditional_shutdown(
        signal_hook::consts::SIGINT,
        130,
        Arc::clone(&cancelled),
    )
    .map_err(|_| registration_error())?;
    let terminate_exit = signal_hook::flag::register_conditional_shutdown(
        signal_hook::consts::SIGTERM,
        143,
        Arc::clone(&cancelled),
    )
    .map_err(|_| registration_error())?;
    let interrupt =
        signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&cancelled))
            .map_err(|_| registration_error())?;
    let terminate =
        signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&cancelled))
            .map_err(|_| registration_error())?;

    Ok(SignalCancellation {
        cancelled,
        _registrations: [interrupt_exit, terminate_exit, interrupt, terminate],
    })
}

/// Non-Unix initialization currently fails closed before protected artifacts
/// because owner-only filesystem/lock semantics are not implemented there. No
/// truthful native cancellation evidence exists on those platforms, so the
/// shared service receives a never-cancelled token rather than a fake one.
// Platform-uniform fallible signature keeps callers on one code path.
#[allow(clippy::unnecessary_wraps)]
#[cfg(not(unix))]
pub(crate) fn installation_cancellation()
-> Result<crate::modules::onboarding::service::NeverCancelled, BackendError> {
    Ok(crate::modules::onboarding::service::NeverCancelled)
}
