//! Execution adapter for `kavrix init`.

use std::io::{IsTerminal as _, Read};

use clap::ArgMatches;

use crate::commands::init::backend::{
    BackendError, BackendErrorCategory, InitBackend, InitializationRequest, InstallationQuery,
    InstallationState, OnboardingStatus, SecretInput, build_initialization_request,
    storage_configuration_for,
};
use crate::commands::init::cancellation::installation_cancellation;
use crate::commands::init::flow::{FlowError, collect_guided_request};
use crate::commands::init::frames::read_secret_frames;
use crate::commands::init::model::{InitCliOptions, StorageKind};
use crate::commands::init::output::{
    completion_lines, installation_status_lines, machine_result_json, progress_line,
};
use crate::commands::init::service::production_backend;
use crate::commands::init::terminal::{DialoguerTerminal, TerminalInteraction};
use crate::core::context::AppContext;
use crate::core::contracts::{CommandInvocation, CommandOutcome};
use crate::core::errors::{AppError, ErrorCode};
use crate::modules::onboarding::service::CancellationToken;
use crate::presentation::terminal::sanitize_control_text;

/// Executes the parsed command through the thin CLI adapter.
pub(crate) fn execute(
    matches: &ArgMatches,
    _invocation: &CommandInvocation,
    context: &AppContext,
) -> Result<CommandOutcome, AppError> {
    if !context.lifecycle().phase().permits_feature_start() {
        return Err(AppError::unclassified(
            "Application lifecycle does not permit starting onboarding.",
        ));
    }

    let options = InitCliOptions::from_matches(matches)?;
    options.validate_routing_shape()?;
    if options.flags.legacy {
        return Err(AppError::new(
            ErrorCode::Unimplemented,
            "Legacy version-2 single-vault initialization is not implemented by the Rust onboarding service. Omit --legacy for database-container onboarding; legacy compatibility is not claimed.",
        ));
    }

    let backend = production_backend(context);
    let stdin_is_terminal = std::io::stdin().is_terminal();
    let stderr_is_terminal = std::io::stderr().is_terminal();
    if machine_mode_for_terminal(&options, stdin_is_terminal) {
        if stdin_is_terminal {
            return Err(AppError::usage(
                "Non-interactive onboarding requires exact protected stdin frames; stdin is a terminal.",
            ));
        }
        if options.storage_or_default() == StorageKind::MongoDb && !options.flags.database_url_stdin
        {
            return Err(AppError::usage(
                "Non-interactive MongoDB onboarding requires --database-url-stdin as the approved secret input channel.",
            ));
        }
        let mut stdin = std::io::stdin().lock();
        run_noninteractive(&options, &backend, &mut stdin)
    } else if stdin_is_terminal && stderr_is_terminal {
        if options.flags.passphrase_stdin || options.flags.database_url_stdin {
            return Err(AppError::usage(
                "Protected stdin-frame flags are not used by guided terminal onboarding; omit them or use non-interactive JSON mode.",
            ));
        }
        run_interactive(&options, &backend)
    } else {
        Err(AppError::usage(
            "Guided onboarding requires terminal stdin and stderr. Use --json --non-interactive (or legacy --json with piped stdin) and exact protected stdin frames for automation.",
        ))
    }
}

fn machine_mode_for_terminal(options: &InitCliOptions, stdin_is_terminal: bool) -> bool {
    options.flags.non_interactive || (options.flags.json && !stdin_is_terminal)
}

/// Runs the production non-interactive contract. Signal cancellation is
/// installed only after protected frames and validation input have been
/// collected, immediately before artifact-producing initialization begins.
fn run_noninteractive(
    options: &InitCliOptions,
    backend: &dyn InitBackend,
    reader: &mut impl Read,
) -> Result<CommandOutcome, AppError> {
    let request = noninteractive_request(options, backend, reader)?;
    let cancellation = installation_cancellation().map_err(|error| error.to_app_error())?;
    complete_noninteractive(request, backend, &cancellation)
}

/// Collects and maps the non-interactive request without installing signal
/// handlers. Keeping this phase separate lets unit tests exercise the frame
/// contract in-process without mutating process-global signal registration.
fn noninteractive_request(
    options: &InitCliOptions,
    backend: &dyn InitBackend,
    reader: &mut impl Read,
) -> Result<InitializationRequest, AppError> {
    let defaults = backend.defaults().map_err(|error| error.to_app_error())?;
    gate_existing_installation(options, backend, &defaults)?;

    let mongo = options.storage_or_default() == StorageKind::MongoDb;
    let expected_frames = if mongo { 5 } else { 4 };
    let frames = read_secret_frames(reader, expected_frames)
        .map_err(|error| AppError::usage(error.message()))?;
    let secrets = secrets_from_frames(frames, mongo)?;
    let request = build_initialization_request(options, &defaults, secrets);
    backend
        .preview(&request)
        .map_err(|error| error.to_app_error())?;
    Ok(request)
}

/// Initializes with the supplied cancellation token. Machine mode emits
/// exactly one stdout document; real progress is consumed but not interleaved
/// into that machine stream.
fn complete_noninteractive(
    request: InitializationRequest,
    backend: &dyn InitBackend,
    cancellation: &dyn CancellationToken,
) -> Result<CommandOutcome, AppError> {
    let result = backend
        .initialize(request, cancellation, &mut |_event| {})
        .map_err(|error| error.to_app_error())?;
    let json = machine_result_json(&result)?;
    Ok(CommandOutcome::with_stdout(json))
}

fn run_interactive(
    options: &InitCliOptions,
    backend: &dyn InitBackend,
) -> Result<CommandOutcome, AppError> {
    let mut terminal = DialoguerTerminal::new();
    let defaults = backend.defaults().map_err(|error| error.to_app_error())?;
    let initial_status = inspect_existing_installation(options, backend, &defaults)?;
    match initial_status.state {
        InstallationState::NotConfigured => {}
        InstallationState::Configured => {
            return Err(installation_error(
                BackendErrorCategory::ExistingInstallation,
                &initial_status,
                "An existing Kavrix installation was detected. Initialization was not attempted and nothing was overwritten.",
            ));
        }
        InstallationState::Incomplete => {
            for line in installation_status_lines(&initial_status) {
                write_terminal_line(&mut terminal, &line)?;
            }
            if !initial_status.retry_safe {
                write_terminal_line(
                    &mut terminal,
                    "Guided setup may continue only by choosing different clean protected destinations; the exact destinations are checked again before initialization.",
                )?;
            }
        }
    }

    let color_enabled = interactive_color_enabled(options);
    let request = collect_guided_request(options, &defaults, backend, &mut terminal, color_enabled)
        .map_err(|error| error.to_app_error())?;
    let cancellation = installation_cancellation().map_err(|error| error.to_app_error())?;

    write_terminal_line(&mut terminal, "")?;
    write_terminal_line(
        &mut terminal,
        if color_enabled {
            "\u{1b}[1mSTEP 7/7  INITIALIZE\u{1b}[0m"
        } else {
            "STEP 7/7  INITIALIZE"
        },
    )?;
    write_terminal_line(
        &mut terminal,
        "Initializing now. Progress lines are reported only at real service stage boundaries.",
    )?;

    let mut progress_write_failed = false;
    let result = {
        let mut render_progress = |event: crate::commands::init::backend::ProgressEvent| {
            if !progress_write_failed && terminal.write_line(&progress_line(&event)).is_err() {
                progress_write_failed = true;
            }
        };
        backend
            .initialize(request, &cancellation, &mut render_progress)
            .map_err(|error| error.to_app_error())?
    };

    for line in completion_lines(&result) {
        write_terminal_line(&mut terminal, &line)?;
    }
    if options.flags.json {
        let json = machine_result_json(&result)?;
        Ok(CommandOutcome::with_stdout(json))
    } else {
        Ok(CommandOutcome::silent())
    }
}

fn write_terminal_line(terminal: &mut dyn TerminalInteraction, line: &str) -> Result<(), AppError> {
    terminal
        .write_line(line)
        .map_err(|error| FlowError::Terminal(error).to_app_error())
}

/// Queries installation state before secret collection using only non-secret
/// routing hints. The retry decision remains service-owned; this adapter only
/// chooses whether the current interface may offer corrective navigation.
fn inspect_existing_installation(
    options: &InitCliOptions,
    backend: &dyn InitBackend,
    defaults: &crate::commands::init::backend::OnboardingDefaults,
) -> Result<OnboardingStatus, AppError> {
    let query = InstallationQuery {
        profile_id: options.profile_id.clone(),
        storage: Some(storage_configuration_for(options, defaults)),
        key_file: Some(
            options
                .key_file
                .clone()
                .unwrap_or_else(|| defaults.key_file.clone()),
        ),
        recovery_file: Some(
            options
                .recovery_file
                .clone()
                .unwrap_or_else(|| defaults.recovery_file.clone()),
        ),
        config_dir: options.config_dir.clone(),
    };
    backend.status(&query).map_err(|error| error.to_app_error())
}

/// Strict non-interactive gate. Configured state always blocks, and incomplete
/// state continues only when the service explicitly says this exact retry is
/// safe because automation has no corrective-navigation channel.
fn gate_existing_installation(
    options: &InitCliOptions,
    backend: &dyn InitBackend,
    defaults: &crate::commands::init::backend::OnboardingDefaults,
) -> Result<Option<OnboardingStatus>, AppError> {
    let status = inspect_existing_installation(options, backend, defaults)?;
    match status.state {
        InstallationState::NotConfigured => Ok(None),
        InstallationState::Configured => Err(installation_error(
            BackendErrorCategory::ExistingInstallation,
            &status,
            "An existing Kavrix installation was detected. Initialization was not attempted and nothing was overwritten.",
        )),
        InstallationState::Incomplete if status.retry_safe => Ok(Some(status)),
        InstallationState::Incomplete => Err(installation_error(
            BackendErrorCategory::Incomplete,
            &status,
            "An incomplete Kavrix installation was detected. Initialization was not attempted because retry safety is uncertain.",
        )),
    }
}

fn installation_error(
    category: BackendErrorCategory,
    status: &OnboardingStatus,
    prefix: &str,
) -> AppError {
    let mut message = prefix.to_owned();
    if !status.message.is_empty() {
        message.push(' ');
        message.push_str(&bounded_inline(&status.message, 420));
    }
    if let Some(guidance) = status.guidance.first() {
        message.push(' ');
        message.push_str(&bounded_inline(guidance, 420));
    }
    BackendError::new(category, message).to_app_error()
}

fn bounded_inline(value: &str, maximum_chars: usize) -> String {
    let sanitized = sanitize_control_text(value).replace(['\n', '\r'], " ");
    let mut chars = sanitized.chars();
    let prefix: String = chars.by_ref().take(maximum_chars).collect();
    if chars.next().is_some() {
        format!("{prefix}...")
    } else {
        prefix
    }
}

fn secrets_from_frames(
    frames: Vec<crate::security::secrets::SecretString>,
    mongo: bool,
) -> Result<SecretInput, AppError> {
    let mut frames = frames.into_iter();
    let mongo_uri = if mongo { frames.next() } else { None };
    let missing =
        || AppError::internal("Protected stdin frame parser returned inconsistent frames.");
    Ok(SecretInput {
        master_passphrase: frames.next().ok_or_else(missing)?,
        master_passphrase_confirmation: frames.next().ok_or_else(missing)?,
        recovery_passphrase: frames.next().ok_or_else(missing)?,
        recovery_passphrase_confirmation: frames.next().ok_or_else(missing)?,
        mongo_uri,
    })
}

fn interactive_color_enabled(options: &InitCliOptions) -> bool {
    if options.flags.no_color || !std::io::stderr().is_terminal() {
        return false;
    }
    if std::env::var_os("NO_COLOR").is_some()
        || std::env::var_os("TERM").is_some_and(|term| term == "dumb")
    {
        return false;
    }
    options.flags.color || !options.flags.ascii
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::{
        complete_noninteractive, machine_mode_for_terminal, noninteractive_request,
        secrets_from_frames,
    };
    use crate::commands::init::backend::{
        BackendError, InitBackend, InitializationPreview, InitializationRequest,
        InitializationResult, InitializationVerification, InstallationQuery, InstallationState,
        OnboardingDefaults, OnboardingStatus, PassphrasePurpose, ProgressEvent,
        StorageConfiguration, StorageValidationInput, VaultValidationInput,
    };
    use crate::commands::init::model::{InitCliOptions, StorageKind};
    use crate::core::errors::{AppError, ErrorCode};
    use crate::modules::onboarding::service::{CancellationToken, NeverCancelled};
    use crate::security::secrets::SecretString;

    fn defaults() -> OnboardingDefaults {
        OnboardingDefaults {
            profile_id: "default".to_owned(),
            data_file: "target/kavrix-test-tmp/default.vault".to_owned(),
            key_file: "target/kavrix-test-tmp/default.key".to_owned(),
            recovery_file: "target/kavrix-test-tmp/default.recovery".to_owned(),
            vault_name: "Personal".to_owned(),
            database: "kavrix".to_owned(),
            database_collection: "kavrix_databases".to_owned(),
            vault_collection: "kavrix_vaults".to_owned(),
        }
    }

    fn result(storage: StorageKind) -> InitializationResult {
        InitializationResult {
            profile_id: "default".to_owned(),
            database_id: "database-id".to_owned(),
            vault_id: "vault-id".to_owned(),
            storage_type: storage,
            storage_location: "target/kavrix-test-tmp/default.vault".to_owned(),
            key_file: "target/kavrix-test-tmp/default.key".to_owned(),
            recovery_file: "target/kavrix-test-tmp/default.recovery".to_owned(),
            recovery_ready: true,
            verification: InitializationVerification {
                key_file_authenticated: true,
                datastore_readback_authenticated: true,
                recovery_kit_authenticated: true,
                profile_selected: true,
            },
        }
    }

    struct FakeBackend {
        configured: bool,
        incomplete_retry_safe: Option<bool>,
        saw_frames_request: std::cell::Cell<bool>,
        progress_events: usize,
    }

    impl FakeBackend {
        fn new() -> Self {
            Self {
                configured: false,
                incomplete_retry_safe: None,
                saw_frames_request: std::cell::Cell::new(false),
                progress_events: 2,
            }
        }

        fn result_for(request: &InitializationRequest) -> InitializationResult {
            let storage = match request.storage {
                StorageConfiguration::Local { .. } => StorageKind::Local,
                StorageConfiguration::MongoDb { .. } => StorageKind::MongoDb,
            };
            result(storage)
        }
    }

    impl InitBackend for FakeBackend {
        fn status(&self, _query: &InstallationQuery) -> Result<OnboardingStatus, BackendError> {
            if self.configured {
                return Ok(OnboardingStatus {
                    state: InstallationState::Configured,
                    message: "Profile default is already configured.".to_owned(),
                    guidance: vec![
                        "Use the existing profile or choose a different isolated test profile."
                            .to_owned(),
                    ],
                    retry_safe: false,
                });
            }
            if let Some(retry_safe) = self.incomplete_retry_safe {
                return Ok(OnboardingStatus {
                    state: InstallationState::Incomplete,
                    message: "An existing artifact occupies the requested destination.".to_owned(),
                    guidance: vec!["Choose different clean protected destinations.".to_owned()],
                    retry_safe,
                });
            }
            Ok(OnboardingStatus {
                state: InstallationState::NotConfigured,
                message: String::new(),
                guidance: Vec::new(),
                retry_safe: true,
            })
        }

        fn defaults(&self) -> Result<OnboardingDefaults, BackendError> {
            Ok(defaults())
        }

        fn validate_storage(
            &self,
            _input: &StorageValidationInput,
            _mongo_uri: Option<&SecretString>,
        ) -> Result<(), BackendError> {
            Ok(())
        }

        fn validate_vault(&self, _input: &VaultValidationInput) -> Result<(), BackendError> {
            Ok(())
        }

        fn validate_passphrase(
            &self,
            _purpose: PassphrasePurpose,
            _passphrase: &SecretString,
            _confirmation: &SecretString,
        ) -> Result<(), BackendError> {
            Ok(())
        }

        fn validate_recovery(
            &self,
            _recovery_file: &str,
            _master_passphrase: &SecretString,
            _recovery_passphrase: &SecretString,
            _recovery_passphrase_confirmation: &SecretString,
        ) -> Result<(), BackendError> {
            Ok(())
        }

        fn passphrase_strength(
            &self,
            _purpose: PassphrasePurpose,
            _passphrase: &SecretString,
        ) -> Result<serde_json::Value, BackendError> {
            Ok(serde_json::json!({"score":3,"label":"strong","feedback":["test strength"]}))
        }

        fn preview(
            &self,
            request: &InitializationRequest,
        ) -> Result<InitializationPreview, BackendError> {
            if request.secrets.master_passphrase.expose_secret().is_empty() {
                return Err(BackendError::validation(
                    "masterPassphrase",
                    "Master passphrase is required.",
                ));
            }
            self.saw_frames_request.set(true);
            Ok(InitializationPreview::default())
        }

        fn initialize(
            &self,
            request: InitializationRequest,
            _cancellation: &dyn CancellationToken,
            progress: &mut dyn FnMut(ProgressEvent),
        ) -> Result<InitializationResult, BackendError> {
            assert!(matches!(
                request.storage,
                StorageConfiguration::Local { .. } | StorageConfiguration::MongoDb { .. }
            ));
            for index in 1..=self.progress_events {
                progress(ProgressEvent {
                    stage: "completing-setup".to_owned(),
                    stage_index: index,
                    stage_count: self.progress_events,
                    message: "synthetic backend stage".to_owned(),
                });
            }
            Ok(Self::result_for(&request))
        }
    }

    fn frame_input() -> &'static [u8] {
        b"synthetic master pass\nsynthetic master pass\nsynthetic recovery pass\nsynthetic recovery pass\n"
    }

    fn run_noninteractive_test(
        backend: &dyn InitBackend,
        input: &mut Cursor<Vec<u8>>,
    ) -> Result<crate::core::contracts::CommandOutcome, AppError> {
        let request = noninteractive_request(&InitCliOptions::default(), backend, input)?;
        complete_noninteractive(request, backend, &NeverCancelled)
    }

    #[test]
    fn noninteractive_success_outputs_one_contract_json_document() {
        let backend = FakeBackend::new();
        let mut input = Cursor::new(frame_input().to_vec());
        let outcome =
            run_noninteractive_test(&backend, &mut input).expect("synthetic initialization");
        let stdout = outcome.stdout().expect("json stdout");
        assert!(stdout.contains("\"status\":\"completed\""));
        assert!(stdout.contains("\"storageType\":\"local\""));
        assert!(!stdout.contains("synthetic master pass"));
        assert!(!stdout.contains("synthetic recovery pass"));
        assert!(backend.saw_frames_request.get());
    }

    #[test]
    fn existing_installation_blocks_before_frames_are_consumed() {
        let mut backend = FakeBackend::new();
        backend.configured = true;
        let mut input = Cursor::new(frame_input().to_vec());
        let error = run_noninteractive_test(&backend, &mut input)
            .expect_err("existing installation must block");
        assert_eq!(error.code(), ErrorCode::InvalidConfiguration);
        assert!(error.message().contains("nothing was overwritten"));
        assert_eq!(input.position(), 0);
    }

    #[test]
    fn non_retry_safe_incomplete_installation_blocks_before_frames_are_consumed() {
        let mut backend = FakeBackend::new();
        backend.incomplete_retry_safe = Some(false);
        let mut input = Cursor::new(frame_input().to_vec());
        let error = run_noninteractive_test(&backend, &mut input)
            .expect_err("unsafe incomplete installation must block");
        assert_eq!(error.code(), ErrorCode::DatastoreFailure);
        assert!(
            error
                .message()
                .contains("Choose different clean protected destinations")
        );
        assert_eq!(input.position(), 0);
    }

    #[test]
    fn malformed_frames_exit_as_usage_and_do_not_echo_secret_canary() {
        let backend = FakeBackend::new();
        let mut input = Cursor::new(b"canary\n".to_vec());
        let error = run_noninteractive_test(&backend, &mut input).expect_err("wrong frame count");
        assert_eq!(error.code(), ErrorCode::UsageError);
        assert!(!error.message().contains("canary"));
    }

    #[test]
    fn frame_mapping_places_mongo_uri_in_secret_only_field() {
        let frames = vec![
            SecretString::new("mongodb://example.invalid"),
            SecretString::new("master"),
            SecretString::new("master"),
            SecretString::new("recovery"),
            SecretString::new("recovery"),
        ];
        let secrets = secrets_from_frames(frames, true).expect("five frames");
        assert!(secrets.mongo_uri.is_some());
    }
    #[test]
    fn json_is_machine_mode_only_when_stdin_is_not_a_terminal() {
        let options = InitCliOptions {
            flags: crate::commands::init::model::InitFlags {
                json: true,
                ..Default::default()
            },
            ..InitCliOptions::default()
        };
        assert!(!machine_mode_for_terminal(&options, true));
        assert!(machine_mode_for_terminal(&options, false));
        let non_interactive = InitCliOptions {
            flags: crate::commands::init::model::InitFlags {
                json: true,
                non_interactive: true,
                ..Default::default()
            },
            ..InitCliOptions::default()
        };
        assert!(machine_mode_for_terminal(&non_interactive, true));
    }
}
