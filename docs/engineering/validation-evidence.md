# Validation evidence

This register records current evidence and its limits. It must not be read as a release approval. Evidence is host- and scope-bound; unlisted platforms, deployment shapes, and interface behaviors are unverified.

## KAV-ONB-001/KAV-UI-003 final unsigned Windows dual-entry-point snapshot (2026-12-11)

Scope: native Windows x86_64 repository-local build, install, CLI onboarding, production-webview interaction, installer in-use protection, shortcut behavior, reinstall preservation, and removal. All test data was isolated below `target/kavrix-test-tmp/`; synthetic passphrases only were used. This is evidence for one unsigned local artifact on this host only; it is not a signed release, signed-updater proof, cross-platform proof, interactive PTY proof, visual-design review, or production-readiness approval.

### Final artifact identity

- CLI: `target/release/kavrix.exe`, 34,464,256 bytes, PE subsystem 3 (console), SHA-256 `99e6db88a4fdae62770052da61adb06692c023ee8408ef8cead9e2af88f674b6`.
- Desktop: `target/release/kavrix-desktop.exe`, 31,139,840 bytes, PE subsystem 2 (Windows GUI), SHA-256 `604e7da9b04fd418ba9cb147db720bfde33c287db471eeb3ea93e39f9ca61351`.
- Installer: `target/release/bundle/nsis/Kavrix_0.1.0_x64-setup.exe`, 19,976,941 bytes, SHA-256 `4b28f4663c6995b5b223c0faccfa570dc4ea097bcfa10650e4b537406ea3a67f`.
- The generated NSIS script uses `kavrix-desktop.exe` as `MAINBINARYNAME`/`MAINBINARYSRCPATH`; shortcuts and finish actions launch it directly with no arguments. Temporary `desktop/Cargo.toml` and `desktop/target` bridge paths were absent after build cleanup.
- The installer payload contains `kavrix.exe`, `kavrix-desktop.exe`, and `uninstall.exe`. The installed CLI SHA-256 exactly matches the release CLI. The installed desktop SHA-256 is `52a56eefc8d8e742e0274340a6ca5d6b61b72a89ed8021069a4087ff30940049`; the small intentional difference from the release desktop binary is the documented Tauri NSIS bundle-type patch, not corruption.

### Installer lifecycle evidence

- Silent installation to a custom repository-local directory exited 0 and wrote the complete payload.
- Desktop and Start Menu shortcuts were created, both targeting the installed `kavrix-desktop.exe` with empty arguments.
- The user uninstall registry entry reported `DisplayName` Kavrix, `DisplayVersion` 0.1.0, the custom install location, and the local uninstaller path.
- With the installed CLI deliberately kept running while awaiting protected stdin frames, rerunning the installer exited 2 and stdout was exactly `Kavrix CLI is running! Please close it first then try again.` The running CLI process remained alive. After controlled termination, the same installer invocation exited 0 and restored the complete payload.
- After CLI onboarding, a same-version silent reinstall exited 0. `auth verify` still exited 0 with zero stderr bytes, and SHA-256 hashes of `data.kvx`, `owner.key`, `recovery.kit`, and `profiles.json` were byte-for-byte unchanged.
- Silent uninstall exited 0; the custom install directory, both shortcuts, and the uninstall registry entry were absent afterward.
- Shortcut text and interactive installer copy were not visually reviewed. Upgrade/downgrade replacement across differing versions, per-machine installation, cancellation, partial-write recovery, signed installer validation, and reboot interaction remain untested.

### Installed-CLI onboarding evidence

- The installed `kavrix.exe` completed `init --json --non-interactive --passphrase-stdin` against isolated synthetic local file storage with exit 0 and zero stderr bytes. Output JSON reported `status: completed`, profile `final-installed-rebuild`, and all verification booleans true (`datastoreReadbackAuthenticated`, `keyFileAuthenticated`, `profileSelected`, `recoveryKitAuthenticated`).
- `auth verify --json --passphrase-stdin` against that profile exited 0 with zero stderr bytes, authenticated the passphrase/binding/database/catalog/anchor, reported one verified vault, and reported database revision 2.
- The encrypted datastore, owner key, recovery kit, and `profiles.json` were present.
- `init --help` and `frames init` on the installed CLI document guided terminal onboarding, `--json --non-interactive`, `--passphrase-stdin`, and the exact non-interactive frame order. Non-GUI scripted onboarding is therefore directly proven on the final installed Windows CLI. Guided human terminal onboarding still lacks interactive Windows PTY automation evidence.

### Production-webview smoke evidence

- The installed `kavrix-desktop.exe` was launched with isolated repository-local `HOME`, XDG config, application-data, and WebView2 data directories. The production binary was driven through Windows UI Automation against the real window and real embedded production frontend. CDP was not used: release builds intentionally disable WebView2 devtools, so a remote-debugging endpoint is not part of the production artifact or validation contract.
- The synthetic vault unlock screen was exposed through UIA with the stored-vault path and master-passphrase edit control. Entering the synthetic passphrase and invoking Unlock opened the real workspace navigation (`Dashboard`, credential areas, `Runtime Activity`, `Security`, and `Settings`).
- Application menu → About opened successfully. UIA verified the required product description, version 0.1.0, `Updater not configured`, maintainer `d4rkNinja`, the public maintainer bio, MIT/license acknowledgement text, Rust/Tauri/React acknowledgement text, and Copy System Information.
- The visible external-resource links were Website, GitHub, Documentation, Changelog, Report an issue, Security disclosure, and the `d4rkNinja` maintainer link. UIA does not expose their href values; exact URL review is source/static evidence rather than runtime DOM evidence in this snapshot.
- Copy System Information wrote only `Application`, `Channel`, `Platform`, updater configuration/phase, active managed execution count, and user agent lines to the clipboard. It did not contain either synthetic passphrase or the isolated home/config paths.
- Application menu → Updates opened the settings section. UIA verified the automatic-check, automatic-download, and release-notes preferences, manual Check for updates action, installed version, and the honest unsigned-build message that signed updater support/endpoints are not configured.
- Desktop process stdout and stderr remained zero bytes.
- The production opener capability was checked as an exact static ACL allowlist: it contains only the approved Kavrix website, GitHub repository/docs/releases/issues/security, and maintainer URLs; it does not contain `example.com` or a wildcard. Direct renderer-to-plugin denial for a disallowed URL could not be driven through UIA and remains covered only by static ACL/source review plus raw IPC ACL tests, not by this production-window interaction.
- A plaintext canary scan after CLI onboarding and the desktop UIA interaction found neither synthetic master nor recovery passphrase anywhere in generated files under the isolated run root, including WebView2 profile data and desktop output files.
- This smoke does not prove complete business workflows, visual resizing/accessibility, external browser completion, signed update installation, Linux/macOS webviews, or picker settlement.

### Final gate evidence for this artifact/source sweep

- `cargo fmt --all -- --check`, `cargo check --locked --all-targets`, and `cargo clippy --locked --all-targets -- -D warnings` passed after the final Rust/updater/dependency changes.
- `cargo test --locked` passed in the final sweep: 444 library tests (1 ignored), 18 CLI black-box tests, 2 organization parity tests, and 0 doc-tests.
- The Tauri release build and NSIS packaging completed with `custom-protocol` and `--no-sign`.
- `npm --prefix desktop/frontend ci` passed with 0 reported npm vulnerabilities. `npm run typecheck` passed. The full frontend suite passed 64 files/561 tests. The production frontend build passed with the existing non-fatal >500 kB chunk warning. `npm run lint` exited 0 but still reports non-failing design-system/React warnings.
- `cargo audit --file Cargo.lock` exited 0 after updating `serde` to 1.0.230 and `serde_json` to 1.0.157; allowed maintenance/unsoundness warnings remain documented rather than hidden. `cargo deny --locked check all` exited 0 for advisories/bans/licenses/sources, with non-failing default-feature warnings.
- `scripts/check-module-boundaries.py`, `scripts/check-docs.py`, and `scripts/check-ui-anti-slop.py` passed. The release workflow YAML parsed successfully. A scan of the production frontend bundle found no development mock-IPC markers.

### Snapshot limits

The updater public key is intentionally empty in source and this artifact was built unsigned with `--no-sign`; the UI correctly reports `Updater not configured`. No signed end-to-end update, invalid signature, interrupted download, failed migration, macOS/Linux package, real release-tag workflow run, or live MongoDB test was performed in this snapshot. Production readiness remains blocked independently by the missing policy/grant/agent-broker/audit workflows recorded in the production-readiness audit.

## KAV-ONB-001 Windows CLI onboarding snapshot (2026-12-11)

**Superseded artifact evidence.** The commands and behavior remain relevant,
but the exact binary/hash snapshot below predates the final dual-binary
installer rebuild. Use the newer 2026-12-11 dual-binary installer snapshot
for current artifact hashes and installed-CLI evidence.

Scope: explicit command-line onboarding without any GUI, using the native Windows release CLI artifact and repository-local isolated destinations. This is local CLI evidence only; it is not installer, desktop-webview, MongoDB, interactive-PTY, or cross-platform evidence.

- `target/release/kavrix.exe --help` exposes `init` as the first command and prints the first-run hint "New here? Run `kavrix init`".
- `target/release/kavrix.exe init --help` documents both guided terminal onboarding and `--json --non-interactive` protected stdin-frame onboarding. `target/release/kavrix.exe frames init` documents the exact mandatory modern frame order.
- A manual native Windows release-binary initialization used `--json --non-interactive` with local file storage and synthetic passphrase frames. It exited 0, emitted exactly one compact JSON document, emitted zero stderr bytes, created the encrypted database, owner key, recovery kit, revision anchors, and profile registry, and reported `datastoreReadbackAuthenticated`, `keyFileAuthenticated`, `profileSelected`, and `recoveryKitAuthenticated` as true.
- `auth verify --json --passphrase-stdin` against that newly initialized profile exited 0 and authenticated the passphrase, key binding, database access, catalog, one vault, and revision anchor.
- A plaintext scan of generated artifacts found neither synthetic master nor recovery passphrase canary.
- `cargo test --locked --test cli_blackbox initialization -- --test-threads=1` passed 3/3: successful non-interactive initialization, machine-safe validation failure, and concurrent initialization winner/loser behavior.
- `cargo test --locked --test cli_blackbox hidden_frames_init_documents_modern_mandatory_recovery_contract -- --exact` passed.
- `cargo test --locked --lib commands::init -- --test-threads=1` passed 53/53, including scripted guided-flow navigation, cancellation, validation correction, protected-frame parsing, output sanitization, and adapter mapping tests.
- Manual test artifacts were confined below `target/kavrix-test-tmp/` and removed after verification.

Limit: guided terminal onboarding is implemented in `kavrix init` and covered by scripted terminal-adapter tests, but this Windows host has no interactive PTY automation evidence. Non-GUI scripted onboarding is directly proven by the release-binary black-box evidence above.

## KAV-UI-003 unsigned Windows desktop packaging snapshot (2026-12-11)

**Superseded artifact evidence.** The packaging defect correction described
below remains historically important, but the exact binaries/installer hash
predate the final dual-binary installer lifecycle rebuild. Use the newer
2026-12-11 dual-binary installer snapshot for current artifact hashes and
native install/removal evidence.

Scope: unsigned local test artifact built from the current dirty working tree with `packaging/build-windows-local.ps1`. This is not a signed release, updater verification, installer lifecycle test, or production-readiness claim.

- The Tauri/NSIS build completed in release mode with `custom-protocol` and `--no-sign`.
- Corrected executable: `target/release/kavrix-desktop.exe`, 30,990,848 bytes, PE subsystem 2 (Windows GUI), SHA-256 `418f94b0239650e02620ab12ad971c84f664075e96739766c81994b1cc31e007`.
- Independent CLI executable built in the same package: `target/release/kavrix.exe`, 34,316,800 bytes, PE subsystem 3 (console), SHA-256 `38e087bc0876c6fd68da6788dc320ddf7c38abdf7af94afc6fb3ccfa3f2d1ed1`. The distinct subsystem and hash prove the desktop artifact is not the earlier misselected console executable.
- Installer: `target/release/bundle/nsis/Kavrix_0.1.0_x64-setup.exe`, 9,598,013 bytes, SHA-256 `132822dec0ee19559ddf8cca151f6ff147294b40bbc35bd6c4b82eadc8e87665`.
- The generated NSIS script uses `kavrix-desktop.exe` as `MAINBINARYNAME` and `MAINBINARYSRCPATH`; shortcuts and finish actions pass no CLI route argument.
- The corrected desktop executable launched a native top-level window titled `Kavrix` in an isolated repository-local home/config smoke environment and remained running until controlled termination.
- Temporary `desktop/Cargo.toml` and `desktop/target` bridge paths were absent after the build cleanup.

Limits: the installer payload was verified through the generated script and exact source artifact metadata, not by extracting the NSIS payload or completing install/upgrade/uninstall. The updater public key remains an empty placeholder in source and `--no-sign` was used, so real signed update download/install behavior is not proven.

## KAV-UI-001 local desktop build smoke snapshot (2026-12-07, Windows development host)

Scope: local test build of the real single-package Rust/Tauri application with the current production React assets embedded through the custom-protocol build. This is not release packaging, installer evidence, signing evidence, or a production-readiness claim.

Build and smoke evidence on this Windows host:

- `npm --prefix desktop/frontend run build` — passed; the existing non-fatal >500 kB chunk warning remains.
- `cargo build --locked --release --features custom-protocol` — passed in 4m23s; only the pre-existing unused-`rustix` manifest warning was emitted.
- Artifact: `target/release/kavrix.exe`, 33 MiB, SHA-256 `74f76d82a789d609f295caabf2ac0263ef476a04f91e74015bfbb30f3360050f`.
- `./target/release/kavrix.exe --version` — passed, output `kavrix 0.1.0`.
- `./target/release/kavrix.exe desktop --help` — passed and confirms the desktop route.
- The production `desktop/frontend/dist` output did not contain the development mock IPC markers (`vault_ui_preview`, `mock-ipc`, or `preview.html`). The built desktop was launched as `kavrix.exe desktop`, not through Vite or `preview.html`.
- Isolated smoke launch used repository-local `HOME`, `APPDATA`, `XDG_CONFIG_HOME`, and `WEBVIEW2_USER_DATA_FOLDER` values under `target/desktop-smoke/`. The process remained alive and responding with a visible top-level window titled `Kavrix`; stdout and stderr were both zero bytes. The process was then terminated. This proves runtime startup and real webview creation on this host only; it does not prove onboarding completion, vault unlock, secret operations, packaging, installer behavior, or visual correctness inside the production window.
- Convenience launcher written for local testing: `target/release/start-kavrix-desktop.cmd`. It is a disposable build artifact, not packaging implementation.

## KAV-UI-001 desktop polish snapshot (2026-12-07, Windows development host)

Scope: presentation-only consolidation in `desktop/frontend` for status/outcome badges, shared metadata and metric lists, empty/loading/error states, Appearance single-choice controls, and the development-preview execution fixture. No Rust/backend behavior was changed.

Evidence on this Windows host:

- `npm run typecheck` — passed.
- `npm run lint` — exit 0 with **401 warnings, 0 errors**; warnings remain pre-existing review signals, mostly shadcn restyle and React effect warnings. The starting baseline for this pass was 411 warnings, 0 errors.
- `npm run test` — passed: **40 files, 311 tests**.
- `npm run build` — passed; the existing non-fatal >500 kB chunk warning remains.
- Browser development preview (`preview.html`, mock IPC) in Carbon visually showed the shared Dot Matrix metric summary, badge-treated recent credential outcomes, badge-treated Usage execution outcomes, and a destructive `Alert` in the execution detail error path. Independent Chrome DevTools Protocol verification then rechecked Carbon and Paper: the recent-activity outcome badges rendered in both themes, the Paper Usage screen rendered the shared metric summary plus `succeeded`/`failed` badges, the execution-detail sheet opened successfully with real variable-delivery, metadata, timeline, revision, and cleanup badges, and the Appearance density `ToggleGroup` changed the root density token to `compact`. This is development-preview evidence only, not production Tauri/webview evidence.
- `git diff --check` — exit 0.
- `scripts/check-ui-anti-slop.py` could not be rerun on this Windows shell because both the Python Store shim and `py` launcher resolve to a missing interpreter. The script remains unverified for this final pass rather than passed.

Limits: no clipboard, secret handling, authorization, MongoDB, packaging, production Tauri/webview, or cross-platform claim is made.

## KAV-ONB-001 current host snapshot

Host: macOS arm64 development machine. Worktree: uncommitted `main-rust` implementation. Test artifacts were confined below `target/kavrix-test-tmp/` during verification and are cleaned after use. Synthetic passphrases/URIs only; no production secrets were used.

### 2026-12-01 final coordinated remediation snapshot

The current uncommitted macOS tree includes the remediation wave previously recorded as source-only: flock-protected initialization locking, MongoDB connectivity/transaction proof before mutation, pre-mutation collection occupancy scanning, TLS-validation-bypass rejection, post-mutation incomplete/ambiguous outcome typing, typed shared initialization previews, operation-scoped desktop progress/cancellation, zeroizing secret IPC transport, desktop `configDir` rejection, MongoDB desktop defaults, explicit least-privilege capability generation, and CLI validation-recovery/frame-contract remediation.

The shared encrypted catalog/vault document model does **not** persist a vault description. Consequently the onboarding request, CLI options/prompts, desktop form, IPC transport, preview contract, and review summary no longer accept or display one. This avoids falsely implying persistence of unsupported metadata.

### Repository gates

The following gates were rerun after those source changes on this macOS arm64 host. Log artifacts are under `target/kavrix-test-tmp/final-gates/` in the working tree used for verification; those logs are disposable verification artifacts rather than source documentation.

| Gate/check | Current result | Evidence limit |
| --- | --- | --- |
| `cargo fmt --all -- --check` | Passed | formatting only |
| `cargo check --locked --all-targets` | Passed | compile/typecheck only |
| `cargo clippy --locked --all-targets -- -D warnings` | Passed | lint evidence only |
| `cargo test --locked` | Passed: **185 unit/integration tests passed, 0 failed, 1 ignored**, plus **9 black-box CLI tests passed, 0 failed** | the ignored test remains the live MongoDB replica-set integration test and was not rerun in this final sweep because repository-local `mongod` tooling was absent |
| `cargo build --locked --release --features custom-protocol` | Passed | compile/package-binary evidence only; not installer/notarization evidence |
| `python3 -B scripts/check-module-boundaries.py` | Passed | import-boundary evidence only |
| `python3 -B scripts/check-docs.py` | Passed at the end of the gate sweep | documentation consistency only; docs were subsequently evidence-updated and rechecked separately |
| `npm --prefix desktop/frontend ci` | Passed; npm reported 0 vulnerabilities | dependency installation evidence; npm warned that `fsevents` has an install script not covered by allow-scripts |
| `npm --prefix desktop/frontend run typecheck` | Passed | presentation typecheck only |
| `npm --prefix desktop/frontend run lint` | Passed with warnings | oxlint reported no errors; fast-refresh/export and React effect warnings remain non-failing review signals |
| `npm --prefix desktop/frontend run test` | Passed: **5 files, 71 tests** | jsdom/typed-service evidence, not real visual webview evidence |
| `npm --prefix desktop/frontend run build` | Passed | production asset build only; one chunk remains above 500 kB and produces a non-fatal warning |
| `cargo audit --file Cargo.lock` | Exit 0 with one allowed warning | `chrono` unmaintained warning; no fixed upgrade reported |
| `cargo deny --locked check all` | Passed | advisories/bans/licenses/sources pass; duplicate/default-feature warnings remain review signals |

A custom-protocol release binary built from the final source was launched as `target/release/kavrix desktop` with isolated repository-local `HOME`/XDG directories. The process remained alive after six seconds and produced zero stdout and zero stderr bytes before controlled termination. macOS accessibility automation (`osascript` window inspection) was unavailable/hung in this shell and was terminated, so this smoke test does **not** count windows or prove visual rendering. It is process/runtime smoke evidence only.

### Legacy compatibility evidence

`compat/fixtures/onb001/` contains a synthetic onboarding fixture family generated by unmodified legacy `DatabaseSession`/`FileEncryptedDatabaseStore` code at legacy commit `b98c9fc0bcb084c989eb44befbc62b19bc838302` (`kavrix` legacy package 0.3.4). The manifest records artifact hashes, plaintext hashes, key digests, database/vault/slot identifiers, and synthetic fixture inputs. These passphrases are fixture-only values and must never be used outside tests.

Automated fixture evidence currently proves:

- all imported artifact SHA-256 hashes match the manifest;
- final and per-revision legacy containers parse byte-exactly and reserialize byte-for-byte;
- owner key armor opens with the synthetic owner passphrase;
- recovery kit opens with the synthetic recovery passphrase;
- owner/recovery/database-root/vault-root key SHA-256 digests match the manifest;
- decrypted catalog plaintext equals the exact captured plaintext bytes;
- decrypted structured vault payload equals the exact captured plaintext bytes;
- owner and recovery revision anchors authenticate at revisions 0, 1, and 2;
- wrong passphrases and ciphertext tampering fail closed;
- owner key files and recovery kits can be reserialized byte-exactly when fixture salt/nonce randomness is supplied.

This is strong onboarding-format evidence, but it is not the complete migration fixture corpus. It does not cover backups, exports, authorization sidecars, sessions, multiple vaults, rich credential/history/attachment content, legacy profile registries, MongoDB document dumps, or deterministic whole-initialization generation under scripted time/randomness.

### Local CLI evidence

Automated evidence includes 41 CLI init adapter tests covering stdin frames, output shape, control sanitization, scripted guided flow state, validation feedback, and adapter mapping. Engine integration evidence covers successful local initialization, artifact modes, registry publication, strict container parsing, wrong-passphrase failure, overwrite protection, cancellation phases, and completed-artifact inspection.

Black-box subprocess evidence in `tests/cli_blackbox.rs` now covers six scenarios, all passing in the coordinated sweep:

1. successful non-interactive initialization with one compact JSON stdout document, empty stderr, verified artifacts, and plaintext-canary scanning;
2. malformed protected frames with stable machine errors, no secret echo, and no artifacts;
3. validation failure without secret echo or artifact creation;
4. concurrent CLI initialization with exactly one winner, typed conflict/existing-installation failure for the loser, and no duplicate overwrite;
5. Unix SIGINT during initialization producing graceful typed cancellation rather than signal death, with pre-datastore artifacts cleaned and locks released;
6. Unix SIGKILL immediately after initialization-lock acquisition leaving a stale lock, followed by dead-owner lock reconciliation and successful retry without secret leakage.

The concurrency case was also repeated five additional targeted times after stabilization and passed 5/5. This is strong macOS subprocess evidence, but it is not interactive PTY evidence and does not prove Windows console/process behavior.

### Desktop/Tauri evidence

The source-faithful debug binary builds with `tauri-build` and embedded ACL metadata and starts without the former `UnknownManifest` panic. Plain release builds both with and without `--features custom-protocol` compile. A normal custom-protocol release process opened one macOS window, remained alive after five seconds, and had empty stdout/stderr before controlled termination. Binary/context inspection found the current production JavaScript and CSS assets embedded in the custom-protocol build; the plain non-custom-protocol build did not use embedded production assets in the same way and is not the production desktop evidence path.

A real macOS WebKit webview probe against the source-built debug binary used raw Tauri IPC and synthetic secrets. Evidence observed:

- `window.__TAURI_INTERNALS__` was present;
- narrow `plugin:event|listen` for `onboarding://progress` succeeded;
- `plugin:event|emit` was denied;
- validation/default/preview commands succeeded;
- cancellation returned `null` and initialization ended with authoritative category `cancelled` before datastore mutation;
- retry completed with all verification booleans true;
- all ten real progress stages were observed;
- incomplete inspection returned real artifact paths and truthful metadata-only guidance;
- generated artifacts and registry were owner-only `0600`.

A production embedded-asset probe then temporarily replaced the built frontend entry with a minimal raw-IPC probe, rebuilt the custom-protocol release binary, initialized through real production embedded assets, restored the real frontend build, and verified the restored hash. It proved that the production embedding/IPC path can initialize end-to-end: container, owner key, recovery kit, anchors, and registry existed with owner-only `0600` modes, stdout/stderr were empty, and synthetic passphrases were absent from generated artifacts. This is important production transport evidence, but because the probe asset was intentionally substituted, it is **not** evidence that the real React production UI was visually exercised.

Frontend jsdom evidence now includes operation-scoped progress filtering: foreign operation IDs are ignored, malformed/extra-key progress payloads are rejected, duplicate initialization is prevented, backend cancellation is not assumed until the authoritative outcome, recovery validation sends the master passphrase for authoritative separation validation, and secrets are absent from rendered DOM/localStorage/sessionStorage.

A native picker probe opened an additional macOS window layer consistent with a picker, but automation could not make the dialog settle or cancel it. Native picker success/cancellation therefore remains unproven rather than failed or fabricated.

This is meaningful macOS webview/IPC evidence, but it is still not visual, keyboard/screen-reader, real production React UI interaction, installer/package, Linux, Windows, CSP/navigation, or post-mutation cancellation evidence.

### MongoDB evidence

A repository-local MongoDB Server 8.2.12 arm64 binary was downloaded into `target/kavrix-test-tmp/mongo-tooling` solely for verification. The ignored live test was explicitly run with `KAVRIX_MONGOD` and passed:

```text
KAVRIX_MONGOD=<repo-local>/mongodb-macos-aarch64--8.2.12/bin/mongod   cargo test --locked mongodb_initialization_end_to_end_against_replica_set --lib -- --ignored
```

The test started an isolated single-node replica set, completed initialization, probed real transaction capability, performed server-side incomplete inspection, observed database revision 2 and exactly one vault document, confirmed `complete-no-incomplete-evidence` with consistent structural evidence, and found no plaintext synthetic passphrases or MongoDB URI in inspected stored artifacts. No `mongod` process remained afterward.

This is real plaintext-loopback single-node replica-set evidence only. It does not close TLS success/failure, remote transport policy, authentication failure, unreachable server, standalone rejection, duplicate conflict, transaction abort, ambiguous commit, concurrency, or exhaustive zero-knowledge scanning of every server-visible field.

### Security remediation evidence

The implementation at the time of the pre-2026-12-01-wave sweep included the following remediations validated by tests or runtime evidence. The later remediation wave recorded in the snapshot above is **not** part of this list because its gate/runtime evidence does not exist yet:

- legacy-compatible revision-anchor path, HKDF domain, authenticated logical envelope, strict parsing, known-answer verification, and read-back verification;
- recovery chain verification from recovery kit through recovery slot to the database root;
- legacy-compatible revision lifecycle and recovery-slot binding;
- legacy passphrase byte-length/one-line enforcement;
- strict database/vault envelope context and revocation vocabulary checks;
- phase-aware cancellation and non-destructive post-mutation failure behavior;
- cross-interface initialization locking and registry publication conflict protection;
- MongoDB transport validation, pre-mutation probing, topology detection, majority+journal writes outside transactions, conservative ambiguous mutation classification, and ambiguous-commit classification;
- zeroizing ownership wrappers for database/vault root keys at verification boundaries;
- no `Debug` exposure on secret-bearing Tauri request transports;
- explicit build-time Tauri ACL generation and command permissions;
- structural incomplete-artifact inspection using non-secret location hints, strict key/recovery/container/anchor metadata comparison, tri-state `consistent`/`inconsistent`/`unknown` reporting, adversarial malformed/mismatched/exposed-artifact tests, and no false same-destination retry claim;
- shared Rust advisory passphrase-strength feedback consumed by desktop IPC and guided CLI presentation;
- explicit controlled zeroizing copies only at the CLI preview adapter boundary;
- operation-bound desktop cancellation state that rejects concurrent initialization and cannot retarget a later operation;
- conservative Unicode casefold/normalization collision validation and owner-only hard-link count validation;
- post-commit registry-publication ambiguity injection proving the operation reports `ambiguous` while inspection reconciles the completed profile/artifact set;
- bounded MongoDB server-side structural inspection using `inspect_contents`, explicit unknown states when the optional in-memory URI or database identity is unavailable, malformed/multiple/revision-lifecycle classification, and synthetic in-memory plus live replica-set evidence;
- operation-scoped desktop progress events using a non-secret ASCII operation identifier, exact frontend payload shape validation, and foreign-operation filtering;
- Unix CLI initialization-time SIGINT/SIGTERM cancellation through the shared cancellation token, with repeated black-box SIGINT evidence;
- black-box SIGKILL stale-lock reconciliation and successful dead-owner retry;
- black-box CLI subprocess initialization with protected stdin frames and plaintext-canary scanning of stdout, stderr, the datastore, key file, recovery kit, anchors, and registry.

## KAV-CRED credential feature snapshot (preliminary — pending gate rerun)

Host: macOS arm64 development machine. Worktree: uncommitted `main-rust` implementation. Test artifacts were confined below `target/kavrix-test-tmp/`; synthetic secrets only.

Scope: KAV-CRED-001 through KAV-CRED-007 and KAV-CRED-013 implemented end to end over `CredentialService` on CLI, TUI, and desktop IPC. New service surface: `template_details`, `validate_template_draft`, `list_vaults`, `duplicate_name_report`, `copy_field`, `CredentialReference::Structured` resolution, and the `ClipboardPort` port with the `LocalClipboard` (arboard) adapter wired in `bootstrap`. Interface surface: all credential CLI leaf routes including legacy `item`/`field` structured adapters and the new `credential`/`template`/hidden `vault`/`has`/`view` namespaces; the Ratatui TUI (`kavrix tui`); and the desktop credentials workspace (`credential_*` typed IPC plus `desktop/frontend/src/features/credentials/`).

### 2026-12-04 preliminary snapshot (pre-gate-rerun)

After recent core fixes (including the active-field-count write bound and related credential service corrections), the current evidence state is **preliminary**:

- `cargo test --locked credential_integration_test` — **5/5 tests pass**, including the new `create_rejects_active_field_count_bound_before_write` regression test. This is a targeted subset run, not the full suite.
- `cargo fmt --all -- --check` and `cargo check --locked --all-targets` — **passed** after the core fixes.
- The full repository gate sweep (`clippy`, full `cargo test`, release build, boundary/docs scripts, frontend gates, `cargo audit`/`deny`) is **pending rerun**. An earlier compile attempt failed before these fixes; the gate table below records the prior snapshot's results and must not be cited as current evidence until the sweep is rerun and this section is updated.
- No interactive PTY, real OS-clipboard, real webview, cross-platform, MongoDB credential-path, or independent-review evidence exists.

Until the full sweep passes on the current tree, KAV-CRED evidence remains **implemented with preliminary macOS unit/integration evidence only** — not verified.

### Repository gates (earlier snapshot — pending rerun on current tree)

The following table records the gate results from the earlier credential snapshot. It is retained for history and must not be read as evidence for the current tree; see the 2026-12-04 preliminary snapshot above.

| Gate/check | Current result | Evidence limit |
| --- | --- | --- |
| `cargo fmt --all -- --check` | Passed | formatting only |
| `cargo check --locked --all-targets` | Passed | compile/typecheck only |
| `cargo clippy --locked --all-targets -- -D warnings` | Passed | lint evidence only |
| `cargo test --locked` | Passed: **221 unit/integration tests, 0 failed, 1 ignored** (live MongoDB replica-set test unchanged, requires `KAVRIX_MONGOD`), plus **9 black-box CLI tests** | macOS host only |
| `cargo build --locked --release` | Passed | compile evidence only; no installer/packaging |
| `python3 -B scripts/check-module-boundaries.py` | Passed | import-boundary evidence only |
| `python3 -B scripts/check-docs.py` | Passed | documentation consistency only |
| `npm --prefix desktop/frontend ci` | Passed | dependency install only |
| `npm --prefix desktop/frontend run typecheck` | Passed | presentation typecheck only |
| `npm --prefix desktop/frontend run lint` | Passed: 0 errors, 22 warnings | oxlint warnings remain review signals |
| `npm --prefix desktop/frontend run test` | Passed: **7 files, 83 tests** | jsdom/typed-service evidence, not real webview evidence |
| `npm --prefix desktop/frontend run build` | Passed | asset build only; >500 kB chunk warning persists |
| `cargo audit --file Cargo.lock` | Exit 0, 4 allowed warnings | `chrono`/`paste` unmaintained, `lru` unsound advisories are pre-existing transitive entries; no vulnerabilities |
| `cargo deny --locked check all` | Passed | `BSL-1.0` added to the license allowlist for `arboard`'s Windows `clipboard-win`/`error-code` transitive deps (OSI-approved permissive) |

### Feature evidence

- Engine: `src/infrastructure/credential_integration_test.rs` covers CRUD/reveal/revision guards, field lifecycle/reorder/cross-vault/corruption fail-closed, template details, draft-validation code aggregation, vault listing, duplicate reports, structured-path resolution, and clipboard-copy enforcement via a `RecordingClipboard` fake; all plaintext-canary assertions use synthetic secrets.
- CLI: shared unlock (stdin secret frames → TTY masked prompt), exit-class mapping, and every leaf adapter compile-checked; no interactive or PTY evidence exists for masked prompts, confirmations, or the template picker.
- TUI: unit tests cover masked rendering, input bounds, reveal-overlay lifecycle, idle lock, and degraded-terminal fallback; no real interactive terminal session evidence.
- Desktop: typed IPC transports (camelCase DTOs, `SecretString` secret fields, per-command capabilities) and React `assertNoSecretResponseKeys` contract guard; jsdom tests only — no visual webview or packaged-app evidence.
- Clipboard: `LocalClipboard` fails typed-unsupported on headless at copy time; auto-clear is best-effort and only clears when the clipboard still holds the copied value; no real OS-clipboard integration evidence (recording fake only).

### Credential-feature non-evidence

Not proven: interactive TUI/CLI sessions on a real terminal; real OS clipboard copy/clear; desktop webview rendering, packaging, or non-macOS platforms; MongoDB datastore coverage of the credential paths; concurrent cross-interface edits; exhaustive canary scans across every error/event/frontend-state path; independent review sign-off at the time this entry was written.

## KAV-CRED-008/009/010 organization and secure-notes snapshot (piecewise — no full gate sweep on the current tree)

Scope: folders, managed tags, secure notes, credential moves, organization-aware filtering, and the legacy organization migration (`migrate preview`/`apply`). Evidence is assembled from the feature implementation handoffs; this snapshot records what exists and what does not, conservatively.

### Evidence that exists (macOS host)

- Engine integration tests in `src/infrastructure/credential_integration_test.rs`: folder hierarchy/movement/filtering/removal atomicity; managed-tag normalization/assign/filter/merge; secure-note unified lifecycle, inheritance rejection, reveal gating, archival. All passing in their recorded runs on macOS.
- Migration tests (`cargo test --locked migration`): 8/8 passed — pure planner tests plus file-store integration tests for atomic/verified/idempotent apply, backup-destination conflict blocking, root fallback, pre-existing-folder suffixing, whitespace adjustment.
- Manual CLI smoke on a disposable file vault under `target/kavrix-test-tmp/`: init → `migrate preview --json` → `migrate apply --json --confirm --backup-file` → post-apply preview; payload version 1→3, backup mode `-rw-------` with verified readback, vault revision 0→1, completion marker present, post-apply `alreadyMigrated`.
- TUI state/palette unit tests covering organization actions, filtering, marks, and note-editor state transitions; a prior full `cargo test` run during the feature checkpoint reported 251 lib + 14 black-box passes, but that run predates the migration tooling and the in-progress TUI editor upgrade.
- Desktop frontend: typecheck/lint/build pass; 169/169 jsdom tests pass including organization sidebar, notes screen, context menus, and the `assertNoSecretResponseKeys` contract guard.

### Evidence that does not exist (must not be claimed)

- No CLI black-box/PTY coverage of the individual `folder`/`tag`/`note`/`migrate` route argument shapes; `tests/org_parity.rs` covers an end-to-end CLI organization round-trip plus confirmation-gated reveal and revision advancement, and `src/commands/migrate` has one manual CLI smoke, but per-route stdin-frame and error-shape matrix coverage does not exist.
- No live-webview ACL/capability enforcement probes; the raw IPC probes in `src/infrastructure/ipc/probe_tests.rs` exercise real generated-handler routing, serde transport deserialization (malformed/wrong-type/oversized/unknown-field bodies), locked-vault, cross-vault, unconfirmed-reveal, stale-revision, recursive-delete-confirmation, and canary-scan enforcement under the Tauri mock runtime, but mock-runtime IPC cannot prove production webview permission gating. Onboarding commands are not probeable under `MockRuntime` because `onboarding_initialize` uses the concrete Wry `AppHandle` (documented in `.devin/agents/handoffs/ipc-probe-results.md`).
- No interactive TUI session evidence; the zeroizing multiline note editor (cursor movement/selection/undo/preview) is unit-test-proven as a state machine, and lock/idle closing drops the zeroizing buffer by construction, but no PTY-driven interactive evidence exists.
- No real OS-clipboard evidence for note copy; recording-fake coverage only.
- No MongoDB-backed evidence for any organization or migration path; no live transaction-capable migration test.
- No cross-platform evidence (macOS only); no Windows/Linux claims.
- No performance/benchmark evidence for large trees or high tag/note counts.
- No CLI-vs-direct-engine parity harness: engine services are `pub(crate)`, so `tests/org_parity.rs` proves CLI executable consistency and six-process concurrent-mutation integrity (typed conflicts, no corruption, no lost successful mutations) rather than direct CLI-vs-engine comparison; structural parity for TUI/desktop holds because all interfaces dispatch through the same services, but that reasoning is architectural, not executable evidence.
- Independent adversarial security review completed (`.devin/agents/handoffs/security-review-04-05.md`); highs remediated, but the renderer-attestation release decision, plaintext-lifetime residuals, capability granularity defects, missing audit surface, and migration recovery posture remain open — see `docs/security/organization-security.md`. Feature 04/05 must not be called release-complete while these stand.
- Migration backup format is migration-scoped with no restore workflow; skipped malformed legacy notes cannot be re-migrated because the completion marker prevents re-application.

## Explicit non-evidence and remaining blockers

KAV-ONB-001 remains **not security-verified and not release-complete**. The final coordinated macOS gate sweep now passes against the remediated source, and black-box CLI coverage includes concurrency, SIGINT cancellation, SIGKILL stale-lock recovery, malformed frames, machine JSON errors, and secret-canary scans. Prior raw-desktop-IPC evidence proves the architecture can initialize through a real macOS webview, but the full IPC initialization/progress/cancellation probe was not repeated against the exact final binary after the last remediation edits. The final custom-protocol release binary passed process smoke only. The following remain unproven:

- visual desktop behavior, real production React UI interaction, keyboard/screen-reader accessibility, or platform-native accessibility APIs;
- native file-picker success or cancellation (the picker-like window appeared but automated settlement failed);
- installer/package/signing/notarization/update behavior;
- real PTY interactive CLI behavior, interactive Ctrl+C, SIGTERM-specific black-box behavior, repeated forced termination, or post-mutation black-box cancellation/crash timing;
- automated CLI/desktop cross-interface equivalence matrix using identical live requests;
- true simultaneous CLI/desktop concurrency;
- Windows ACL/process/console behavior; non-Unix protected filesystem and locking fail closed by design and remain unsupported until native implementation/evidence exists;
- Linux packaging/webview behavior;
- complete MongoDB operational matrix: TLS success/failure, remote transport, authentication failure, unreachable server, standalone rejection, duplicate conflicts, transaction abort, ambiguous commit, concurrency, and exhaustive server-side zero-knowledge scanning;
- publication-failure injection at every datastore/recovery/anchor boundary;
- systematic secret-canary scanning across every possible error, progress event, Mongo document, frontend state, crash artifact, and operating-system residual copy;
- deterministic whole-initialization compatibility against migration scenarios outside the imported onboarding fixture family.

The feature should therefore be described as substantially implemented with strong macOS engineering evidence for the pre-remediation-wave snapshot and source-level remediation pending final gates for the current tree — not as production-ready or fully security-verified.

## Update rule

Every implementation or verification change must update this register in the same change with exact commands, results, platform, and evidence limits. A failed or missing gate is evidence of a failed/blocked gate; never delete a gate or broaden a claim merely to make this register green.

## Feature 10/11 in-progress evidence log

Recorded during the security/key-management implementation cycle. Entries are evidence-bound and must not be generalized beyond their stated scope.

### Passed before final integration repair

- `infrastructure::key_lifecycle_test`: initial 6/6 file-store lifecycle tests passed locally; `share_key_first_unlock_creates_anchor_and_consumes_bootstrap_once` subsequently passed in 14.37 s.
- `infrastructure::credential_integration_test`: 10/10 passed before later key/anchor integration edits.
- Targeted onboarding/vault/migration set: 10/10 passed before later integration edits.
- Manual CLI fixture: `kavrix init --json --non-interactive --passphrase-stdin` succeeded; `kavrix key verify --json` returned full authenticated verification with catalog, one vault, and anchor verification for a local file-backed fixture.
- `python3 -B scripts/check-docs.py`: passed after security/key documentation updates.
- `python3 -B scripts/check-module-boundaries.py`: passed after security/key implementation.
- `cargo audit --file Cargo.lock`: exited 0 with four allowed warnings. Noted advisories: unmaintained `chrono 0.4.45` and `paste 1.0.15`; unsound `lru 0.12.5` advisories RUSTSEC-2026-0253 and RUSTSEC-2026-0002, both transitive with patched upgrades available. These warnings are not cryptography-specific and require dependency triage before release claims.
- `cargo deny --locked check all`: exited 0 with existing/default-feature warnings, including direct `argon2` default features and numerous transitive Tauri/MongoDB feature warnings.

### Explicit blockers/not-yet evidence

- Full `cargo fmt/check/clippy/test/build` gates were not complete when this log entry was written because interface implementation was still converging.
- Adversarial tests were added in `src/infrastructure/security_key_adversarial_test.rs` but initially could not execute because concurrent TUI implementation had compile errors; they must be rerun after integration.
- MongoDB integration evidence is absent because no transaction-capable MongoDB endpoint was available locally (`127.0.0.1:27017` closed). This is an environmental blocker, not waived scope.
- Raw security/key IPC probes, frontend gates, native build, cross-platform evidence, performance measurements, and independent final security review remain required before completion.


### 2026-12-04 integrated Feature 10/11 gate snapshot

Host: macOS arm64 development machine. Synthetic secrets only; artifacts below `target/kavrix-test-tmp/`.

Passed on the final integrated tree after security/key, CLI, TUI, desktop IPC, and adversarial-test integration:

- `cargo fmt --all -- --check`: passed.
- `cargo check --locked --all-targets`: passed.
- `cargo clippy --locked --all-targets -- -D warnings`: passed with zero warnings.
- `cargo test --locked`: passed — 328 lib tests plus 14 CLI black-box tests and 2 organization parity tests; one live MongoDB test remains ignored without `KAVRIX_MONGOD`.
- `cargo test --locked key_lifecycle_test --lib`: passed 8/8 after adding final database verification following rewrap/copy.
- `cargo test --locked key_security_ipc_round_trip_and_transport_boundaries --lib`: passed, proving registered raw mock-runtime IPC round trip, malformed/unknown-field rejection, confirmation enforcement, ACL remote-origin denial, and output/event secret-canary absence for security/key commands.
- `python3 -B scripts/check-module-boundaries.py`: passed.
- `python3 -B scripts/check-docs.py`: passed.
- `cargo build --locked --release`: passed.
- `npm --prefix desktop/frontend run typecheck`: passed.
- `npm --prefix desktop/frontend run lint`: passed.
- `npm --prefix desktop/frontend run test`: passed 15 files / 183 tests.
- `npm --prefix desktop/frontend run build`: passed. Existing >500 kB chunk warning remains a performance/packaging review signal, not a security proof.
- `cargo audit --file Cargo.lock`: exit 0 with four allowed warnings (`chrono`, `paste`, and two `lru` unsound advisories). These are dependency-review debt and must be triaged before release claims.
- `cargo deny --locked check all`: exit 0; advisories/bans/licenses/sources pass with pre-existing feature warnings.

Manual CLI file-backed lifecycle evidence on macOS, using `target/kavrix-test-tmp/manual-security-cli/`:

- `key change-passphrase`: returned verified `passphrase-rewrap-not-key-rotation` receipt.
- `key copy`: returned verified `protected-copy-same-database-authority` receipt.
- `db key create`: returned verified version-2 `whole-database-share-key-one-time-bootstrap` receipt.
- `security verify`: returned full authenticated verification: catalog verified, one vault verified, revision anchor verified, database revision 2.
- `security status`: returned redacted cryptographic-suite and structural key metadata without secrets.
- Owner key, copied key, share key, recovery kit, and anchors were mode `0600`; vault file retained protected ownership in the fixture.
- Release-binary wall-clock measurements for `security verify` on this development host were approximately 0.633 s on first invocation and 0.095 s on a repeated invocation. These are coarse operational observations dominated by fixed Argon2id work and process startup, not calibrated benchmarks.

Adversarial/compatibility evidence now passing in the full suite includes strict armor grammar/bounds, malicious KDF rejection before derivation, noncanonical encoding rejection, malformed authenticated payload rejection, owner-binding tamper rejection, revision rollback/fork/exact-vault-set rejection, v2 bootstrap round trip/cross-database rejection, legacy fixture byte-compatible opening/reserialization, wrong-passphrase behavior, protected-copy overwrite behavior, first-share bootstrap consumption, and output/error secret-canary scans.

### Remaining Feature 10/11 non-evidence

- No transaction-capable MongoDB integration evidence: local `127.0.0.1:27017` was unavailable and the live replica-set test remains environment-gated/ignored.
- No real interactive PTY TUI evidence. TUI is unit/integration tested; no human or scripted terminal workflow matrix exists.
- No production embedded-webview, visual/accessibility, packaging, native-picker, Windows, or Linux evidence.
- No true fuzz target or corpus-duration evidence. The implemented adversarial matrix and deterministic malformed/tampered cases are strong negative coverage but are not a substitute for sustained fuzzing.
- No independent final security-review completion evidence yet at the time this snapshot was written.
- No cross-interface automated operation parity harness using identical live requests across CLI/TUI/desktop.
- Coarse wall-clock measurements only; no allocation or hotspot profiling.


### 2026-12-04 security-review remediation snapshot

Following the independent security review, the current tree includes additional concurrency remediations and targeted macOS file-backend evidence:

- File-backed `create_vault_transactional` and `update_database` now hold `<data>.lock` across read/check/publish. Held-lock regression passes.
- Runtime credential/vault mutations hold `<data-file>.transition.lock` across commit and anchor publication. Held-lock payload-mutation regression passes.
- Share bootstrap reconciliation re-reads database/vault state inside the transition lock before accepting/consuming bootstrap. Held-lock first-use regression passes within `share_key_first_unlock_creates_anchor_and_consumes_bootstrap_once`.
- Vault removal revalidates final/active/default/confirmation/revision predicates inside the serialized mutation, with default-vault registry state read under `profiles.json.lock`. Deterministic stale-active and stale-confirmation regression passes.
- Profile registry writers rendezvous on `profiles.json.lock`. Held-lock default-vault regression passes.
- Protected-key overwrite rejects non-key vault/anchor artifacts and preserves their bytes; valid same-database owner-key overwrite succeeds.
- Key rewrap/copy/share acquire database transition locks; copy/share destinations use destination-scoped cooperating-process locks.
- Zero-length pre-metadata crash-window locks are adoptable while malformed non-empty locks remain busy; unit coverage added.
- Onboarding collision validation now includes both `<data>.lock` and `<data>.transition.lock`.
- Targeted evidence: `key_lifecycle_test` copy/share/lock cases pass individually; `credential_integration_test` transition/removal/registry-lock cases pass individually; concurrent vault creation never reports a lost successful create in the added test.

Final gate output for this exact tree: `cargo fmt --all -- --check`, `cargo check --locked --all-targets`, `cargo clippy --locked --all-targets -- -D warnings`, `python3 -B scripts/check-module-boundaries.py`, and `python3 -B scripts/check-docs.py` passed. `cargo test --locked` passed with 334 lib tests, 14 CLI black-box tests, and 2 organization-parity tests; one live MongoDB test remains ignored. `cargo build --locked --release` passed. Residual non-evidence remains: MongoDB cross-key/database-scoped locking and live MongoDB operation evidence, deterministic race injection for pre-lock bootstrap refresh, independent review of these latest remediations, non-Unix platforms, production webview, interactive TUI, sustained fuzzing, and automated cross-interface parity.


### 2026-12-04 final focused re-review verdict

A final read-only security re-review of the concurrency remediations concluded:

- Vault-removal stale predicates are fixed for cooperating processes.
- Bootstrap pre-lock snapshot acceptance is fixed for file-backed storage.
- Registry split writers are serialized.
- No new critical or high deadlock/correctness issue was visible in the inspected scope.

The review also recorded two low residual items: a very narrow lock-adoption race in the microseconds between another process's lock-file creation and flock acquisition, and a stale default-vault write if vault removal interposes between `set_default` catalog resolution and registry write. Accepted/open limitations remain MongoDB cross-key/cross-host locking and non-cooperating same-user writers. These are availability/residual-risk items, not proof of silent ciphertext compromise.

After full-test remediation, the CLI incomplete-installation gate now treats *lock-only* remnants as retryable because the initialization attempt itself revalidates/adopts the lock and fails closed if a live holder exists. Partial key/datastore/recovery/anchor artifacts remain non-retryable manual-inspection state.

## 2026-12-05 hidden file-backed database destruction snapshot

Scope: hidden `kavrix destroy` for authenticated modern file-backed database containers (`OP-VAULT-011`/`KAV-VAULT-008`). The operation deletes the encrypted database/all vaults, owner key, validated same-database key/share/recovery artifacts and adjacent anchors, lock artifacts, and the selected profile registration; when the registry becomes empty it also removes the registry and an empty configuration directory. MongoDB destruction, legacy v2 destroy parity, TUI/desktop destruction, interactive PTY evidence, and non-macOS evidence remain absent.

Targeted evidence on macOS arm64 with synthetic secrets under `target/kavrix-test-tmp/`:

- `cargo test --locked hidden_destroy --test cli_blackbox -- --nocapture`: **2/2 passed** — default `kavrix.recovery` auto-discovery destruction, custom recovery `--artifact` destruction, missing custom-artifact refusal, wrong exact-confirmation refusal, arbitrary non-Kavrix artifact refusal, artifact/profile/registry/config cleanup assertions, and plaintext-canary scans.
- `cargo test --locked hidden_frames_destroy --test cli_blackbox -- --nocapture`: passed — `frames destroy` documents `passphrase, DESTROY <databaseId>, DELETE REVISION <revision>` and no legacy vault/challenge contract.
- `cargo test --locked catalog_contains_exactly_the_approved_executable_surface --lib -- --nocapture`: passed.
- Release smoke: `target/release/kavrix destroy --help` shows only supported profile/confirmation/artifact options; unsupported legacy direct routing flags are not advertised.

Final gate sweep for the current tree on macOS arm64:

- `cargo fmt --all -- --check`: passed.
- `cargo check --locked --all-targets`: passed.
- `cargo clippy --locked --all-targets -- -D warnings`: passed with zero warnings.
- `cargo test --locked`: passed — **339 lib tests, 0 failed, 1 ignored** (live MongoDB test remains environment-gated), **18 CLI black-box tests passed**, **2 organization-parity tests passed**, doc-tests trivially passed.
- `cargo build --locked --release`: passed.
- `cargo build --locked --release --features custom-protocol`: passed; `target/release/kavrix` reports `kavrix 0.1.0`, size approximately 17 MiB, SHA256 `8bcbc0a3442d86d827539111d902772370af2c1dcad7bcc3198df5277988dc74`.
- `python3 -B scripts/check-module-boundaries.py`: passed.
- `python3 -B scripts/check-docs.py`: passed.
- `git diff --check`: passed.
- `npm --prefix desktop/frontend ci`: passed.
- `npm --prefix desktop/frontend run typecheck`: passed.
- `npm --prefix desktop/frontend run lint`: exited successfully with pre-existing warnings (39 warning lines; no errors).
- `npm --prefix desktop/frontend run test`: passed — **16 files, 188 tests**.
- `npm --prefix desktop/frontend run build`: passed; existing >500 kB chunk warning remains a packaging/performance review signal.
- `cargo audit --file Cargo.lock`: exit 0 with the existing four allowed warnings (`chrono`/`paste` unmaintained and two transitive `lru` unsound advisories); release triage remains required.
- `cargo deny --locked check all`: `advisories ok, bans ok, licenses ok, sources ok` with pre-existing default-feature warnings.

Non-evidence/limits: no interactive terminal confirmation PTY test, no crash/partial-deletion fault-injection matrix, no MongoDB destruction behavior, no Windows/Linux evidence, no TUI/desktop adapter, no audit-event emission because the audit surface is unimplemented, and no independent security-review subagent sign-off for this destruction workflow. Multi-file destruction is not atomic; partial failure is reported rather than rolled back.


## 2026-12-06 dashboard analytics snapshot (documentation update)

Host: Windows 10.0.26300 development machine. Branch `main-rust`, uncommitted worktree. Synthetic data only; no production vault was read. This entry was written while updating design and engineering documentation, so it records what was actually run and nothing more.

- `cargo test --locked analytics --lib`: **passed, 7/7** -
  `window_defaults_and_rejects_invalid_ranges`,
  `credential_series_totals_match_recorded_records`,
  `project_dashboard_reports_outcomes_distributions_and_durations`,
  `project_filter_scopes_the_series`,
  `forecast_gates_on_volume_and_period_progress`,
  `dashboard_output_never_contains_environment_values`, and
  `missing_credential_reference_is_reported`. This is targeted unit evidence
  for the Rust aggregation service, not interface or visual evidence.
- Desktop dashboard source exists under
  `desktop/frontend/src/features/dashboard/` with typed contracts mirroring the
  Rust serialization. Both dashboards (Credentials, Projects) are wired as
  their mode's landing destination. The former staged workspace transition
  (`workspace-transition.tsx`) was later removed: mode switches commit
  immediately and pointer switches play one short panel fade
  (`features/workspace/mode-switch.tsx`).
- TUI dashboard and terminal transition: **not present in this tree**. The TUI
  provides the usage view (executions, events, active tab, aggregate
  statistics) and project screens, but no analytics dashboard and no
  transition overlay. The TUI rules in `docs/design/interaction-patterns.md`
  are therefore normative design constraints, not evidence of implementation.
- Full gates (`cargo fmt`/`check`/`clippy`/`test`/`build`, boundary and docs
  scripts, frontend `ci`/`typecheck`/`lint`/`test`/`build`, `cargo audit`,
  `cargo deny`): **pending final verification** for this tree.
  `python3 -B scripts/check-docs.py` could not run on this host because no
  Python interpreter resolved; it remains unverified, not passed.
- Visual verification: **none**. No GUI automation was available, so there is
  no screenshot, keyboard, or webview interaction evidence for either
  dashboard, and the TUI was not exercised interactively. jsdom tests are not
  visual evidence.
- No MongoDB, cross-platform, or production-vault evidence exists for the
  analytics path.

## 2026-12-07 dashboard and TUI final verification snapshot

Host: Windows 10.0.26300 development machine. Branch `main-rust`, uncommitted
worktree. Synthetic data only. This supersedes the TUI line in the
2026-12-06 entry: the Ratatui Credentials and Projects dashboards and the
terminal transition are now implemented in `src/presentation/tui/`
(`dashboard.rs`, `screens/dashboard.rs`, `transition.rs`), and the TUI suite is
128/128 passing.

- `cargo fmt --all -- --check`, `cargo check --locked --all-targets`,
  `cargo clippy --locked --all-targets -- -D warnings`: **passed** (only the
  pre-existing unused-`rustix` manifest warning).
- `cargo test --locked --lib presentation::tui`: **passed, 128 tests**
  (10 added: dashboard ownership/errors/scroll, transition policy, empty and
  stale rendering, ASCII glyphs).
- `cargo test --locked --lib activity::analytics`: **passed, 7 tests**.
- `cargo test --locked`: **335 passed, 70 failed, 1 ignored**. All 70 failures
  are Windows platform limitations in protected-filesystem, credential
  integration, and onboarding integration tests
  (`owner-only protected filesystem enforcement is not implemented on this
  platform`, `configuration directory is unsafe`); none is in the analytics or
  TUI code. The full suite is therefore not green on this host.
- `cargo build --locked --release --features custom-protocol`: **passed**
  (5m38s). Plain `cargo build --locked --release` was not run because it would
  overwrite the production binary with a dev-URL build; the custom-protocol
  build is the desktop release artifact.
- Frontend: `typecheck` **passed**; `test` **255/255 across 30 files**;
  `lint` **0 errors, 396 warnings**; `build` **passed** with the pre-existing
  chunk-size warning.
- Boundary, documentation-consistency, and anti-slop scripts: **not run**,
  because no Python interpreter is installed on this host. Unverified, not
  passed.
- Visual verification: **none**. No GUI automation was available, and the TUI
  was not exercised interactively; jsdom and `TestBackend` tests are not
  visual evidence.

## 2026-12-07 appearance shell correction snapshot

Host: Windows 10.0.26300. Branch `main-rust`, uncommitted worktree. Browser
evidence used the development-only `preview.html` mock and is visual/interaction
evidence only, not production Tauri evidence.

Implemented and checked in this pass:

- Global Ctrl/Cmd+K command palette added for real shell navigation, project
  creation, and vault locking. A browser regression was found and fixed:
  `CommandDialog` previously rendered command children outside the `cmdk`
  context, crashing the React tree when opened. jsdom regression coverage now
  exercises palette rendering and command dispatch.
- Workspace motion now consumes the authoritative Appearance setting: Full ->
  cinematic, Reduced -> minimal, Off/OS reduced-motion -> no animation.
- The transition atmosphere was replaced with a bounded SVG dot field and CSS
  scanline; no canvas or WebGL remains in that path.
- Credentials and Projects primary activity charts now use the shared
  segmented dot-matrix chart over returned analytics buckets. Light-mode
  browser review caught the missing utility definition; it was fixed and the
  chart rechecked visibly in Paper.
- Mobile content chrome now exposes the real sidebar trigger when the sidebar
  becomes an off-canvas sheet.
- Settings tabs use the shared accessible Tabs primitive rather than buttons
  with tab ARIA.
- Overlay/destructive/elevated colors were centralized into semantic tokens;
  dialog/sheet/drawer backdrops no longer use raw black alpha or backdrop blur.
- SIL OFL license texts for all bundled font families are included in source
  and copied through `public/font-licenses/` into the frontend distribution.

Verification actually run:

- `npm run typecheck`: passed.
- `npm run test`: passed - **38 files, 300 tests**.
- `npm run lint`: exit 0; warnings remain in pre-existing primitive restyle
  and React effect migration areas, with no errors.
- `npm run build`: passed; existing >500 kB main chunk warning remains.
- `cargo fmt --all -- --check`: passed.
- `cargo check --locked --all-targets`: passed with the pre-existing unused
  `rustix` manifest warning.
- `cargo clippy --locked --all-targets -- -D warnings`: passed with the same
  manifest warning.
- `python -B scripts/check-module-boundaries.py` (Python 3.12): passed.
- `python -B scripts/check-ui-anti-slop.py` (Python 3.12): passed.
- `python -B scripts/check-docs.py` (Python 3.12): **failed** on pre-existing
  `.factory/skills/context-doctor/` format/link defects unrelated to the
  desktop redesign. That gate is therefore not green in this worktree.
- Browser interaction evidence: Ctrl+K palette opened visibly; Credentials
  dashboard reviewed in Paper light mode; segmented activity chart visibly
  rendered after the correction. Earlier Carbon review covered Settings ->
  Appearance structure. This remains mock-backed development-preview evidence,
  not production webview evidence.

`cargo test --locked`: **not green on this Windows host**. Library tests passed
(**417 passed, 0 failed, 1 ignored**), but the CLI black-box suite failed
**12 of 19** tests because test configuration directories are rejected as
unsafe on this platform (`configuration directory is unsafe Field: configDir`).
This matches the previously recorded Windows platform limitation and is not a
frontend regression. No production Tauri, packaged application, MongoDB, or
cross-platform visual evidence was produced.


### Activity calendar correction addendum

The browser-reviewed calendar defect was corrected after the snapshot above:
sparse heatmap cells are densified only within the response's authoritative UTC
range, zero-count days remain visible, the development mock returns range-shaped
heatmap cells, and the visual encoding uses segmented cells rather than opacity
swatches. Verification: frontend typecheck passed; targeted ActivityHeatmap and
CredentialsDashboard tests passed (2 files, 4 tests); frontend lint exited 0
with the existing warning set. Paper and Carbon browser previews were inspected.

### Dashboard duplication correction addendum

The Credentials and Projects desktop dashboards were corrected so sparse or
single-record data is not repeated across decorative charts. Duplicate
operation/scope encodings were removed or consolidated; health matrix cells now
represent the worst finding per credential; chart peak text follows the selected
metric; trends require two active buckets; single-category comparisons are not
stretched into meaningless full-width bars; outcome/scope/duration/forecast
panels are hidden unless they add a real comparison or pass their service gate.
The development mock now keeps heatmap, series, metrics, rankings, and recent
activity in the same selected range so preview evidence is coherent. Verification
on 2026-12-07: frontend typecheck passed; full Vitest suite passed (**39 files,
302 tests**); production frontend build passed with the existing >500 kB chunk
warning; lint exited 0 with the pre-existing warning set. Browser preview was
inspected in Carbon for both dashboards. This remains development-preview
evidence, not production Tauri evidence.

### Hover-affordance correction addendum

A centralized `--hover` interaction token was added after browser review showed
that Carbon uses the same solid value for popovers, muted surfaces, accents, and
several hover states, making hover feedback disappear inside dialogs. Buttons,
toggles, menu/command/select/combobox items, table rows, tag-manager rows,
color swatches, and sidebar tag chips now use the shared surface-relative hover
affordance. Tag color controls expose named tooltips and pointer/ring feedback;
sidebar tag chips no longer suppress hover. Verification: typecheck passed;
lint exited 0 with the pre-existing warning set; the full frontend suite passed (**39 files, 302 tests**); production
frontend build passed with the existing chunk-size warning; the Carbon browser
preview showed visible hover feedback and color tooltips in Manage tags.

### Theme-toggle and residual hover addendum

A later Windows pass added the persistent desktop titlebar light/dark toggle.
The toggle consumes the centralized resolved appearance state, writes only an
explicit `light` or `dark` preference, and leaves System selectable in
Settings → Appearance; the phase-local onboarding duplicate was removed. The
same pass migrated residual feature-level hover gaps to the centralized
`bg-hover` token with reduced-motion guards: native window controls,
appearance theme/preset/accent choices, sidebar navigation/folder/tag rows,
credential rows, storage option cards, environment tabs, dashboard drilldown
links, and advanced disclosures. Verification on this host: frontend
typecheck passed; targeted titlebar tests passed (3 tests); the full Vitest
suite passed (**40 files, 311 tests**); frontend lint exited 0 with **412
warnings and 0 errors** (the warnings are the existing non-failing review
set). The development preview exposed the toggle in the persistent titlebar,
clicked through Carbon and Paper with the persisted explicit preference
changing each time, and showed a visible sidebar-row hover state. This is
development-preview evidence only; no production Tauri or packaged-application
visual evidence was produced.

### Windows GUI desktop packaging addendum

Host: Windows 10.0.26300 x86_64. Branch `main-rust`, uncommitted worktree.
Scope: local GUI desktop artifact generation and smoke evidence only; this is
not release approval.

Implemented packaging surface:

- `desktop/tauri.conf.json` now selects `desktop/windows/hooks.nsh` for NSIS.
- The NSIS hooks make Start Menu/Desktop shortcuts and the installer finish
  action invoke the single executable as `kavrix.exe desktop`. The bare
  executable remains the CLI/TUI route; no startup-routing rule was weakened.

Verification actually run on this host:

- `powershell -NoProfile -ExecutionPolicy Bypass -File
  packaging/build-windows-local.ps1` exited 0. The script used Tauri CLI
  2.13.0, completed the production frontend build, compiled the Rust release
  binary with `--features custom-protocol` in 4m39s, and produced the NSIS
  bundle. Because the repository intentionally keeps the only Cargo package at
  the root while Tauri metadata lives in `desktop/`, the script creates a
  temporary hardlink/junction layout bridge and passes `--manifest-path
  ../Cargo.toml`. Post-run inspection confirmed that neither
  `desktop/Cargo.toml` nor `desktop/target` remained in the worktree.
- Final installer artifact:
  `target/release/bundle/nsis/Kavrix_0.1.0_x64-setup.exe`
  (9,209,788 bytes). SHA-256:
  `64967e2f14d39fe41f41e364a0ad88ce28bc6cc38d2188b37776d4140e172db9`.
- Final bundler-patched executable: `target/release/kavrix.exe`
  (29,633,024 bytes). SHA-256:
  `403f872ec7595ca9534759b9575cb2b1dcb42e21b1b4cf10312bfdc2420b1efb`.
  `./target/release/kavrix.exe --version` printed `kavrix 0.1.0`, and
  `desktop --help` printed the desktop route. The production frontend
  distribution still contains no mock IPC/preview markers.
- The installer was silently installed into repository-local
  `target/kavrix-install-smoke/` and then removed. Both the Start Menu and
  Desktop shortcuts pointed at the installed `kavrix.exe` with arguments exactly
  `desktop`. The installed executable launched a responding native window
  titled `Kavrix`. Silent uninstall exited 0; the test installation directory,
  both shortcuts, and the per-user uninstall registry entry were absent after
  cleanup.
- The final installed executable was launched as `kavrix.exe desktop` with
  repository-local `HOME`, `APPDATA`, `LOCALAPPDATA`, `XDG_CONFIG_HOME`,
  `TEMP`, `TMP`, and `WEBVIEW2_USER_DATA_FOLDER` values. The process remained
  responding with window title `Kavrix`; the WebView2 child command line used
  the isolated repository-local user-data folder; stdout and stderr were both
  zero bytes. The smoke process was terminated and the smoke directory removed.
- Convenience local shortcut written as a disposable build artifact:
  `target/release/Kavrix Desktop.lnk`; inspected target was
  `target/release/kavrix.exe`, arguments exactly `desktop`, working directory
  `target/release`.
- `desktop/tauri.conf.json` parses as JSON and `git diff --check` passed for
  the packaging/documentation files touched in this pass.

Limits: the installer is unsigned and local-test-only. No MSI, macOS, Linux,
signing/notarization, provenance, reproducibility, SBOM, upgrade, downgrade,
rollback, interactive-installer copy review, release publication, production
vault workflow, or cross-platform evidence exists. The verified entrypoint is
only the local unsigned Windows build script above; it is not a release
pipeline and does not make the artifact distributable.

## 2026-12-08 storage destination validation correction snapshot

Host: Windows 10.0.26300 development machine. Branch `main-rust`, uncommitted
worktree. Synthetic data only.

Change: user-reported onboarding blocker `write directory is not owner-only
protected` for `D:/kavrix/test.vault`. The destination directory itself is no
longer required to be owner-only. `validate_write_directory` now requires only
a real, non-link directory; `ensure_owner_only_directory` accepts a pre-existing
directory as-is and still creates new directories owner-only. The secrecy
boundary is the protected file object: every artifact is created with its own
owner-only DACL (Windows) or mode 0600 (POSIX), published through a create-new
staging file, and revalidated after publication.

Evidence:

- `cargo test --locked --lib`: **418 passed, 0 failed, 1 ignored** (includes new
  `shared_directory_is_accepted_and_files_stay_owner_only`: a directory
  deliberately broadened to Everyone-full-control on Windows / mode 0777 on
  POSIX is accepted, while files created inside are single-ACE owner-only and
  remain strictly readable).
- `cargo fmt --all -- --check`, `cargo clippy --locked --all-targets -- -D
  warnings`, `cargo build --locked --release`: **passed** (only the
  pre-existing unused-`rustix` manifest warning).
- `cargo test --locked`: **418 lib tests passed**; `tests/cli_blackbox.rs`
  **17 passed, 2 failed**. Both failures
  (`project_environment_execution_and_usage_round_trip_redacts_and_persists`,
  `managed_execution_injects_environments_and_propagates_outcomes`) are
  pre-existing Windows failures that invoke `/bin/sh` and were confirmed to
  fail identically with the change reverted (baseline worktree), so they are
  not introduced by this change.
- Manual end-to-end through the release binary: initialized a full vault into
  a directory whose DACL was broadened to `Everyone:(OI)(CI)(F)` (the reported
  `D:\kavrix` scenario). Init completed with
  `datastoreReadbackAuthenticated`, `keyFileAuthenticated`,
  `recoveryKitAuthenticated`, `profileSelected` all true. `icacls` confirmed
  `vault.db`, `vault.key`, and `recovery.kit` each carry exactly one ACE
  (`<user>:(F)`) with inheritance removed, proving the broad parent DACL does
  not propagate to protected files. Test artifacts were removed afterwards.
- Boundary, documentation-consistency, and anti-slop scripts remain
  **unrun** (no Python interpreter on this host); unverified, not passed.
- No macOS/Linux native execution evidence is produced by this Windows-host
  change; the POSIX path was changed symmetrically but is unverified on those
  platforms.

## 2026-12-10 — system-wide input selection audit and shared pickers

Change: consolidated entity identity selection behind `ColorPicker`,
`IconPicker`, `IconColorPicker`, and `EntityAppearancePreview`; hardened legacy
color rendering; added shared `PathInput`; wired native open/save artifact
pickers into security/recovery path fields; extended `onboarding_pick_file`
with backward-compatible optional `open`/`save` mode; audited production input
surfaces in `docs/engineering/input-selection-audit.md`.

Evidence:

- `npm --prefix desktop/frontend run typecheck`: passed.
- `npm --prefix desktop/frontend run lint`: passed with 0 errors; pre-existing
  warning volume remains.
- `npm --prefix desktop/frontend run test -- --run`: **543 passed, 0 failed**
  across 61 files.
- `npm --prefix desktop/frontend run build`: passed.
- `cargo fmt --all -- --check`, `cargo check --locked --all-targets`,
  `cargo clippy --locked --all-targets -- -D warnings`: passed.
- `cargo test --locked`: **437 library + 17 CLI black-box + 2 organization
  parity tests passed**, 1 MongoDB live test ignored pending a server.
- `cargo build --locked --release`: passed.
- Python boundary/docs/anti-slop gates and `cargo audit`/`cargo deny` remain
  environment-blocked exactly as recorded in `docs/testing/end-to-end-verification.md`.
- Native platform file-picker interaction is not proven by jsdom or the audit
  shell; typed IPC shape and component integration are verified, but a human
  Windows native-dialog pass remains unverified.
