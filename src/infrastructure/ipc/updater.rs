//! Thin Tauri adapters for signed application updates.
//!
//! Update verification is performed exclusively by the official Tauri updater
//! plugin. This module only serializes metadata, coordinates concurrency,
//! reports progress, and gates restart/install lifecycle transitions.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::{Value, json};
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_updater::{Error as UpdaterError, Update, UpdaterExt};

use super::tauri::{DesktopCloseState, IpcError, ipc_error_named};

pub(crate) const UPDATER_PROGRESS_EVENT: &str = "kavrix://updater-progress";

/// In-process count of managed child executions started by this desktop
/// instance. It is deliberately not a usage-record projection: usage records
/// are vault-dependent and can be stale, whereas install/restart safety needs
/// the live process count in this application process.
#[derive(Debug, Default, Clone)]
pub(crate) struct DesktopExecutionActivity {
    active: Arc<AtomicUsize>,
    update_installing: Arc<AtomicBool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExecutionActivityConflict {
    UpdateInstalling,
    ExecutionActive,
}

impl DesktopExecutionActivity {
    /// Starts tracking a managed execution unless update installation has
    /// entered the process-exit critical section. The check/increment/check
    /// sequence pairs with `begin_update_install` using `SeqCst` ordering so a
    /// concurrent execution cannot slip through after installation observes
    /// a zero execution count.
    pub(crate) fn track(&self) -> Result<DesktopExecutionActivityGuard, ExecutionActivityConflict> {
        if self.update_installing.load(Ordering::SeqCst) {
            return Err(ExecutionActivityConflict::UpdateInstalling);
        }
        self.active.fetch_add(1, Ordering::SeqCst);
        if self.update_installing.load(Ordering::SeqCst) {
            self.active.fetch_sub(1, Ordering::SeqCst);
            return Err(ExecutionActivityConflict::UpdateInstalling);
        }
        Ok(DesktopExecutionActivityGuard {
            activity: self.active.clone(),
        })
    }

    /// Enters the update install/restart critical section only when no
    /// desktop-managed execution is active. The returned guard releases the
    /// critical section if installation fails before process exit.
    pub(crate) fn begin_update_install(
        &self,
    ) -> Result<DesktopUpdateInstallGuard, ExecutionActivityConflict> {
        if self.update_installing.swap(true, Ordering::SeqCst) {
            return Err(ExecutionActivityConflict::UpdateInstalling);
        }
        if self.active_count() != 0 {
            self.update_installing.store(false, Ordering::SeqCst);
            return Err(ExecutionActivityConflict::ExecutionActive);
        }
        Ok(DesktopUpdateInstallGuard {
            update_installing: self.update_installing.clone(),
            armed: true,
        })
    }

    #[must_use]
    pub(crate) fn active_count(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }
}

#[derive(Debug)]
pub(crate) struct DesktopExecutionActivityGuard {
    activity: Arc<AtomicUsize>,
}

impl Drop for DesktopExecutionActivityGuard {
    fn drop(&mut self) {
        self.activity.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Debug)]
pub(crate) struct DesktopUpdateInstallGuard {
    update_installing: Arc<AtomicBool>,
    armed: bool,
}

impl DesktopUpdateInstallGuard {
    /// Marks installation as successfully completed. The critical section is
    /// intentionally retained for the remaining lifetime of this process so no
    /// new managed execution starts from an already-replaced application image
    /// while the required restart is pending.
    pub(crate) fn complete(mut self) {
        self.armed = false;
    }
}

impl Drop for DesktopUpdateInstallGuard {
    fn drop(&mut self) {
        if self.armed {
            self.update_installing.store(false, Ordering::SeqCst);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpdaterPhase {
    Idle,
    Checking,
    UpdateAvailable,
    Downloading,
    Downloaded,
    Installing,
    RestartRequired,
    Error,
}

impl UpdaterPhase {
    fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Checking => "checking",
            Self::UpdateAvailable => "available",
            Self::Downloading => "downloading",
            Self::Downloaded => "downloaded",
            Self::Installing => "installing",
            Self::RestartRequired => "restart-required",
            Self::Error => "error",
        }
    }

    fn busy(self) -> bool {
        matches!(self, Self::Checking | Self::Downloading | Self::Installing)
    }
}

struct DownloadedUpdate {
    version: String,
    bytes: Arc<Vec<u8>>,
}

struct UpdaterInner {
    phase: UpdaterPhase,
    update: Option<Update>,
    downloaded: Option<DownloadedUpdate>,
    last_checked_at: Option<String>,
    last_error: Option<String>,
    downloaded_bytes: u64,
    total_bytes: Option<u64>,
}

impl Default for UpdaterInner {
    fn default() -> Self {
        Self {
            phase: UpdaterPhase::Idle,
            update: None,
            downloaded: None,
            last_checked_at: None,
            last_error: None,
            downloaded_bytes: 0,
            total_bytes: None,
        }
    }
}

/// Shared updater state. The downloaded bytes are non-secret installer data;
/// keeping them in memory is intentional because the official updater API
/// verifies exactly the bytes supplied to `install`.
pub(crate) struct DesktopUpdaterState {
    inner: Mutex<UpdaterInner>,
}

impl Default for DesktopUpdaterState {
    fn default() -> Self {
        Self {
            inner: Mutex::new(UpdaterInner::default()),
        }
    }
}

fn lock_inner(state: &DesktopUpdaterState) -> Result<MutexGuard<'_, UpdaterInner>, IpcError> {
    state
        .inner
        .lock()
        .map_err(|_| ipc_error_named("internal", "updater state lock failed"))
}

fn now_timestamp() -> String {
    crate::shared::time::format_canonical_timestamp(std::time::SystemTime::now())
        .unwrap_or_else(|| "1970-01-01T00:00:00.000Z".into())
}

fn update_metadata(update: &Update) -> Value {
    let download_size = update
        .raw_json
        .get("platforms")
        .and_then(Value::as_object)
        .and_then(|platforms| {
            platforms.values().find_map(|platform| {
                let url_matches = platform
                    .get("url")
                    .and_then(Value::as_str)
                    .is_some_and(|url| url == update.download_url.as_str());
                if url_matches {
                    platform
                        .get("size")
                        .and_then(Value::as_u64)
                        .or_else(|| platform.get("downloadSize").and_then(Value::as_u64))
                } else {
                    None
                }
            })
        });
    json!({
        "version": update.version,
        "currentVersion": update.current_version,
        "date": update.date.map(|date| date.to_string()),
        "notes": update.body,
        "target": update.target,
        "downloadUrl": update.download_url.as_str(),
        "downloadSize": download_size,
    })
}

fn updater_configured(app: &AppHandle) -> bool {
    let Some(config) = app.config().plugins.0.get("updater") else {
        return false;
    };
    let pubkey_configured = config
        .get("pubkey")
        .and_then(Value::as_str)
        .is_some_and(|value| !value.trim().is_empty());
    let endpoint_configured = config
        .get("endpoints")
        .and_then(Value::as_array)
        .is_some_and(|endpoints| {
            !endpoints.is_empty()
                && endpoints.iter().all(|endpoint| {
                    endpoint
                        .as_str()
                        .is_some_and(|url| url.starts_with("https://"))
                })
        });
    pubkey_configured && endpoint_configured
}

fn status_json(
    app: &AppHandle,
    state: &DesktopUpdaterState,
    active_executions: usize,
) -> Result<Value, IpcError> {
    let inner = lock_inner(state)?;
    let package = app.package_info();
    Ok(json!({
        "currentVersion": package.version.to_string(),
        "applicationName": package.name,
        "identifier": app.config().identifier,
        "releaseChannel": if cfg!(debug_assertions) { "development" } else { "stable" },
        "buildProfile": if cfg!(debug_assertions) { "debug" } else { "release" },
        "targetOs": std::env::consts::OS,
        "targetArch": std::env::consts::ARCH,
        "configured": updater_configured(app),
        "phase": inner.phase.as_str(),
        "lastCheckedAt": inner.last_checked_at,
        "lastError": inner.last_error,
        "update": inner.update.as_ref().map(update_metadata),
        "downloaded": inner.downloaded.is_some(),
        "downloadedBytes": inner.downloaded_bytes,
        "totalBytes": inner.total_bytes,
        "activeExecutions": active_executions,
        // The official updater's Windows NSIS handoff uses the configured
        // passive mode plus its default restart-after-install behavior. That
        // installer exits this process directly and relaunches it; the install
        // IPC promise is therefore not expected to resolve on Windows. Other
        // desktop update paths return successfully and require an explicit
        // application restart action.
        "installerRestartBehavior": if cfg!(target_os = "windows") { "automatic" } else { "manual" },
        "restartRequired": inner.phase == UpdaterPhase::RestartRequired,
    }))
}

fn emit_progress(app: &AppHandle, payload: Value) {
    // Event delivery is best-effort UI progress; the authoritative operation
    // result is still returned by the invoking command.
    let _ = app.emit(UPDATER_PROGRESS_EVENT, payload);
}

fn busy_error() -> IpcError {
    ipc_error_named(
        "conflict",
        "another update operation is already in progress",
    )
}

fn begin_operation(state: &DesktopUpdaterState, phase: UpdaterPhase) -> Result<(), IpcError> {
    let mut inner = lock_inner(state)?;
    if inner.phase.busy() {
        return Err(busy_error());
    }
    inner.phase = phase;
    inner.last_error = None;
    Ok(())
}

fn validate_download_start(
    phase: UpdaterPhase,
    update_version: Option<&str>,
    downloaded_version: Option<&str>,
) -> Result<(), IpcError> {
    if phase.busy() {
        return Err(busy_error());
    }
    let Some(update_version) = update_version else {
        return Err(ipc_error_named(
            "validation",
            "no available update has been checked",
        ));
    };
    if let Some(downloaded_version) = downloaded_version {
        if downloaded_version == update_version {
            return Err(conflict_error(
                "the checked update has already been downloaded",
            ));
        }
        return Err(conflict_error(
            "the downloaded update no longer matches the checked update; check again",
        ));
    }
    Ok(())
}

fn begin_download(state: &DesktopUpdaterState) -> Result<Update, IpcError> {
    let mut inner = lock_inner(state)?;
    validate_download_start(
        inner.phase,
        inner.update.as_ref().map(|update| update.version.as_str()),
        inner
            .downloaded
            .as_ref()
            .map(|downloaded| downloaded.version.as_str()),
    )?;
    let update = inner
        .update
        .clone()
        .ok_or_else(|| ipc_error_named("validation", "no available update has been checked"))?;
    inner.phase = UpdaterPhase::Downloading;
    inner.last_error = None;
    inner.downloaded_bytes = 0;
    inner.total_bytes = None;
    Ok(update)
}

fn fail_operation(
    state: &DesktopUpdaterState,
    app: &AppHandle,
    phase: UpdaterPhase,
    error: &IpcError,
) {
    if let Ok(mut inner) = lock_inner(state) {
        inner.phase = UpdaterPhase::Error;
        inner.last_error = Some(error.message.clone());
    }
    emit_progress(
        app,
        json!({
            "phase": phase.as_str(),
            "state": "error",
            "error": error.message,
        }),
    );
}

fn updater_error(error: &UpdaterError) -> IpcError {
    let (category, message): (&str, String) = match error {
        UpdaterError::Network(_) | UpdaterError::Reqwest(_) | UpdaterError::Http(_) => (
            "network",
            "the update server or download could not be reached".to_owned(),
        ),
        UpdaterError::Minisign(_)
        | UpdaterError::Base64(_)
        | UpdaterError::SignatureUtf8(_)
        | UpdaterError::SignedVersionMismatch { .. }
        | UpdaterError::MissingSignedVersion => (
            "signature",
            "the update package failed cryptographic signature verification".to_owned(),
        ),
        UpdaterError::EmptyEndpoints | UpdaterError::InsecureTransportProtocol => (
            "configuration",
            "secure updater endpoints are not configured for this build".to_owned(),
        ),
        UpdaterError::UnsupportedArch | UpdaterError::UnsupportedOs => (
            "unsupported",
            "this operating system or architecture does not have a supported update artifact"
                .to_owned(),
        ),
        UpdaterError::TargetNotFound(_) | UpdaterError::TargetsNotFound(_) => (
            "unsupported",
            "the update manifest does not contain an artifact for this platform".to_owned(),
        ),
        UpdaterError::AuthenticationFailed => (
            "authorization",
            "update installation authorization was declined or failed".to_owned(),
        ),
        UpdaterError::Io(_)
        | UpdaterError::TempDirNotFound
        | UpdaterError::TempDirNotOnSameMountPoint
        | UpdaterError::FailedToDetermineExtractPath => (
            "storage",
            "the update package could not be written to a safe temporary location".to_owned(),
        ),
        UpdaterError::ReleaseNotFound => (
            "network",
            "the update server did not return a valid release".to_owned(),
        ),
        _ => (
            "update",
            "the update operation could not be completed safely".to_owned(),
        ),
    };
    ipc_error_named(category, message)
}

fn conflict_error(message: &str) -> IpcError {
    ipc_error_named("conflict", message)
}

#[tauri::command]
pub(crate) async fn updater_status(
    app_handle: tauri::AppHandle,
    state: State<'_, DesktopUpdaterState>,
    activity: State<'_, DesktopExecutionActivity>,
) -> Result<Value, IpcError> {
    status_json(&app_handle, &state, activity.active_count())
}

#[tauri::command]
pub(crate) async fn updater_check(
    app_handle: tauri::AppHandle,
    state: State<'_, DesktopUpdaterState>,
    activity: State<'_, DesktopExecutionActivity>,
) -> Result<Value, IpcError> {
    begin_operation(&state, UpdaterPhase::Checking)?;
    emit_progress(&app_handle, json!({"phase":"checking","state":"started"}));
    if !updater_configured(&app_handle) {
        let error = ipc_error_named(
            "configuration",
            "signed updater support is not configured for this build",
        );
        fail_operation(&state, &app_handle, UpdaterPhase::Checking, &error);
        return Err(error);
    }
    let Ok(updater) = app_handle.updater() else {
        let error = ipc_error_named(
            "configuration",
            "signed updater support is not configured for this build",
        );
        fail_operation(&state, &app_handle, UpdaterPhase::Checking, &error);
        return Err(error);
    };
    match updater.check().await {
        Ok(Some(update)) => {
            let metadata = update_metadata(&update);
            let timestamp = now_timestamp();
            if let Ok(mut inner) = lock_inner(&state) {
                if inner
                    .downloaded
                    .as_ref()
                    .is_some_and(|downloaded| downloaded.version != update.version)
                {
                    inner.downloaded = None;
                }
                inner.update = Some(update.clone());
                inner.phase = UpdaterPhase::UpdateAvailable;
                inner.last_checked_at = Some(timestamp);
                inner.last_error = None;
            }
            emit_progress(
                &app_handle,
                json!({"phase":"available","state":"completed","update":metadata}),
            );
        }
        Ok(None) => {
            let timestamp = now_timestamp();
            if let Ok(mut inner) = lock_inner(&state) {
                inner.update = None;
                inner.downloaded = None;
                inner.phase = UpdaterPhase::Idle;
                inner.last_checked_at = Some(timestamp);
                inner.last_error = None;
                inner.downloaded_bytes = 0;
                inner.total_bytes = None;
            }
            emit_progress(
                &app_handle,
                json!({"phase":"idle","state":"completed","current":true}),
            );
        }
        Err(error) => {
            if let Ok(mut inner) = lock_inner(&state) {
                inner.last_checked_at = Some(now_timestamp());
            }
            let error = updater_error(&error);
            fail_operation(&state, &app_handle, UpdaterPhase::Checking, &error);
            return Err(error);
        }
    }
    status_json(&app_handle, &state, activity.active_count())
}

#[tauri::command]
pub(crate) async fn updater_download(
    app_handle: tauri::AppHandle,
    state: State<'_, DesktopUpdaterState>,
    activity: State<'_, DesktopExecutionActivity>,
) -> Result<Value, IpcError> {
    let update = begin_download(&state)?;
    let version = update.version.clone();
    let event_handle = app_handle.clone();
    let mut downloaded = 0_u64;
    let result = update
        .download(
            move |chunk_length, content_length| {
                downloaded = downloaded.saturating_add(u64::try_from(chunk_length).unwrap_or(0));
                emit_progress(
                    &event_handle,
                    json!({
                        "phase":"downloading",
                        "state":"progress",
                        "version":version,
                        "downloadedBytes":downloaded,
                        "totalBytes":content_length,
                    }),
                );
            },
            {
                let event_handle = app_handle.clone();
                move || {
                    emit_progress(
                        &event_handle,
                        json!({"phase":"verifying","state":"progress"}),
                    );
                }
            },
        )
        .await;
    match result {
        Ok(bytes) => {
            let total_bytes = u64::try_from(bytes.len()).ok();
            if let Ok(mut inner) = lock_inner(&state) {
                inner.downloaded = Some(DownloadedUpdate {
                    version: update.version.clone(),
                    bytes: Arc::new(bytes),
                });
                inner.phase = UpdaterPhase::Downloaded;
                inner.last_error = None;
                inner.downloaded_bytes = total_bytes.unwrap_or(0);
                inner.total_bytes = total_bytes;
            }
            emit_progress(
                &app_handle,
                json!({
                    "phase":"downloaded",
                    "state":"completed",
                    "version":update.version,
                    "verified":true,
                    "totalBytes":total_bytes,
                }),
            );
        }
        Err(error) => {
            let error = updater_error(&error);
            fail_operation(&state, &app_handle, UpdaterPhase::Downloading, &error);
            return Err(error);
        }
    }
    status_json(&app_handle, &state, activity.active_count())
}

#[tauri::command]
pub(crate) async fn updater_install(
    app_handle: tauri::AppHandle,
    state: State<'_, DesktopUpdaterState>,
    activity: State<'_, DesktopExecutionActivity>,
    close_state: State<'_, DesktopCloseState>,
) -> Result<Value, IpcError> {
    // Enter the execution critical section before mutating updater state. If
    // validation or another update operation rejects install, the updater must
    // remain retryable instead of becoming stuck in the installing phase.
    let install_guard = activity
        .begin_update_install()
        .map_err(|conflict| match conflict {
            ExecutionActivityConflict::ExecutionActive => conflict_error(
                "a managed execution is active; wait for it to finish before installing an update",
            ),
            ExecutionActivityConflict::UpdateInstalling => {
                conflict_error("an update installation is already in progress")
            }
        })?;
    let (update, bytes) = {
        let mut inner = lock_inner(&state)?;
        if inner.phase.busy() {
            return Err(busy_error());
        }
        let Some(update) = inner.update.clone() else {
            return Err(ipc_error_named(
                "validation",
                "no available update has been checked",
            ));
        };
        let Some(downloaded) = inner.downloaded.as_ref() else {
            return Err(ipc_error_named(
                "validation",
                "the update has not finished downloading",
            ));
        };
        if downloaded.version != update.version {
            return Err(conflict_error(
                "the downloaded update no longer matches the checked update; check again",
            ));
        }
        let bytes = downloaded.bytes.clone();
        inner.phase = UpdaterPhase::Installing;
        (update, bytes)
    };
    if let Err(error) = update.verify(bytes.as_slice()) {
        let error = updater_error(&error);
        fail_operation(&state, &app_handle, UpdaterPhase::Installing, &error);
        return Err(error);
    }
    emit_progress(
        &app_handle,
        json!({"phase":"installing","state":"started","verified":true}),
    );
    // Installation is an explicit user lifecycle action. Mark the close gate
    // so the official Windows installer handoff or a non-Windows restart is
    // not misclassified as an implicit application close.
    close_state.request_close();
    match update.install(bytes.as_slice()) {
        Ok(()) => {
            close_state.clear_close();
            if let Ok(mut inner) = lock_inner(&state) {
                inner.phase = UpdaterPhase::RestartRequired;
                inner.last_error = None;
            }
            emit_progress(
                &app_handle,
                json!({"phase":"restart-required","state":"completed"}),
            );
            install_guard.complete();
        }
        Err(error) => {
            close_state.clear_close();
            let error = updater_error(&error);
            fail_operation(&state, &app_handle, UpdaterPhase::Installing, &error);
            return Err(error);
        }
    }
    status_json(&app_handle, &state, activity.active_count())
}

#[tauri::command]
pub(crate) async fn updater_restart(
    app_handle: tauri::AppHandle,
    state: State<'_, DesktopUpdaterState>,
    activity: State<'_, DesktopExecutionActivity>,
    close_state: State<'_, DesktopCloseState>,
) -> Result<(), IpcError> {
    {
        let inner = lock_inner(&state)?;
        if inner.phase != UpdaterPhase::RestartRequired {
            return Err(ipc_error_named(
                "validation",
                "no installed update is waiting for restart",
            ));
        }
    }
    // Successful installation completes the install guard intentionally,
    // leaving the process-lifetime update critical section active. That
    // critical section is what blocks new executions while restart is pending,
    // so reacquiring it here would falsely report a concurrent install. The
    // zero-count check is defense in depth for state corruption or a future
    // transition that reaches restart-required without that invariant.
    if activity.active_count() != 0 {
        return Err(conflict_error(
            "a managed execution is active; wait for it to finish before restarting",
        ));
    }
    close_state.request_close();
    app_handle.request_restart();
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::{
        DesktopExecutionActivity, DesktopUpdaterState, UpdaterPhase, begin_download,
        validate_download_start,
    };

    #[test]
    fn execution_activity_guard_is_exactly_once() {
        let activity = DesktopExecutionActivity::default();
        assert_eq!(activity.active_count(), 0);
        {
            let _first = activity
                .track()
                .expect("test execution tracking must succeed");
            let _second = activity
                .track()
                .expect("test execution tracking must succeed");
            assert_eq!(activity.active_count(), 2);
        }
        assert_eq!(activity.active_count(), 0);
    }

    #[test]
    fn busy_phases_are_explicit() {
        assert!(UpdaterPhase::Checking.busy());
        assert!(UpdaterPhase::Downloading.busy());
        assert!(UpdaterPhase::Installing.busy());
        assert!(!UpdaterPhase::UpdateAvailable.busy());
        assert!(!UpdaterPhase::Downloaded.busy());
    }

    #[test]
    fn update_install_critical_section_blocks_new_executions() {
        let activity = DesktopExecutionActivity::default();
        let install = activity
            .begin_update_install()
            .expect("first install critical section must succeed");
        assert!(activity.track().is_err());
        assert!(activity.begin_update_install().is_err());
        drop(install);
        assert!(activity.track().is_ok());
    }

    #[test]
    fn completed_install_blocks_executions_until_process_restart() {
        let activity = DesktopExecutionActivity::default();
        let install = activity
            .begin_update_install()
            .expect("first install critical section must succeed");
        install.complete();
        assert!(activity.track().is_err());
        assert!(activity.begin_update_install().is_err());
    }

    #[test]
    fn rejected_download_without_checked_update_does_not_mark_busy() {
        let state = DesktopUpdaterState::default();
        let Err(error) = begin_download(&state) else {
            panic!("download without a checked update must fail")
        };
        assert_eq!(error.category, "validation");
        let inner = state.inner.lock().expect("test state lock must succeed");
        assert_eq!(inner.phase, UpdaterPhase::Idle);
    }

    #[test]
    fn duplicate_download_of_same_checked_update_is_rejected() {
        let error = validate_download_start(UpdaterPhase::Downloaded, Some("1.2.3"), Some("1.2.3"))
            .expect_err("downloading the same checked update twice must fail");
        assert_eq!(error.category, "conflict");
        assert!(
            validate_download_start(UpdaterPhase::Downloaded, Some("1.2.4"), Some("1.2.3"))
                .is_err(),
            "a stale downloaded artifact must require a fresh check"
        );
    }

    #[test]
    fn atomic_counter_does_not_underflow_in_guard_order() {
        let activity = DesktopExecutionActivity::default();
        let first = activity
            .track()
            .expect("test execution tracking must succeed");
        let second = activity
            .track()
            .expect("test execution tracking must succeed");
        drop(first);
        assert_eq!(activity.active.load(Ordering::SeqCst), 1);
        drop(second);
        assert_eq!(activity.active.load(Ordering::SeqCst), 0);
    }
}
