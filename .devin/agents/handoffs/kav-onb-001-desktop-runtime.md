# KAV-ONB-001 Desktop/Tauri Runtime Investigation Handoff

## Status

## 2026-12-01 final remediation addendum

This handoff is a historical investigation snapshot. Several negative findings below were subsequently remediated and must not be quoted as current state without checking `docs/engineering/validation-evidence.md`:

- the root `custom-protocol` feature now exists and release builds with it pass;
- `build.rs` now uses `tauri-build`, explicit onboarding command permissions, capability inputs, and rebuild tracking;
- the desktop capability now grants event listen/unlisten plus explicit onboarding commands only;
- progress events are operation-scoped and raw-IPC evidence later observed all ten stages in a real webview probe;
- a final custom-protocol release binary passed process smoke (alive after six seconds, zero stdout/stderr), though visual rendering and full final-binary IPC re-probing remain unverified.

The detailed timestamps, commands, and limitations below remain useful evidence for the snapshot in which they were collected.

**Mixed, with strong new runtime evidence but explicit unresolved release/security blockers.**

Verified on this host:

- the single `kavrix` binary compiles with the `desktop` route;
- the custom Tauri context in `desktop/tauri.conf.json` is accepted by Tauri codegen;
- a debug desktop process launches in the current macOS Aqua session;
- a native on-screen window matching the configured `980x760` size was observed;
- the debug webview navigates to `http://localhost:1420` with macOS WebKit;
- real Tauri IPC can invoke onboarding commands in the actual desktop webview;
- one fully synthetic local-storage onboarding initialization completed through real desktop IPC and created owner-only artifacts in an isolated test directory;
- all investigation-created runtime artifacts were removed and no desktop process or port-1420 listener was left behind.

Still blocked or unverified:

- production frontend embedding/serving;
- least-privilege capability enforcement;
- frontend progress-event subscription;
- packaging/bundling/icons for release;
- visual rendering, interaction, CSP/navigation behavior, natural window close semantics, cancellation, pickers, recovery inspection, MongoDB, and non-macOS behavior.

This handoff is investigation evidence only. It does not make KAV-ONB-001 release-ready and does not update feature documentation.

## Scope, constraints, and worktree caveat

- Feature IDs: `KAV-ONB-001`; relevant presentation context: `KAV-UI-003`.
- Repository: `/Users/radheykrishnaaa/Documents/GitHub/oss/kavrix`.
- Branch: `main-rust`, HEAD `e3e91c1`, with a dirty worktree before and during the investigation.
- Host: macOS `27.2.1` (`26B131`), arm64, Darwin kernel `27.2.0`; active GUI session was `Aqua` for uid 501.
- Toolchain observed: `rustc 1.100.0`, `cargo 1.100.0`, `node v26.4.0`, `npm 11.17.0`.
- The user prohibited edits to Rust source/docs and prohibited commits. No Rust source, documentation, or commit was modified by this investigation. This handoff file is the only intentional repository file written by this task.
- Temporary runtime files were confined to `target/kavrix-test-tmp/desktop-*` and removed.
- **Concurrency caveat:** another implementation agent actively modified `src/infrastructure/ipc/tauri.rs` and `src/modules/onboarding/service.rs` during the investigation. Evidence below identifies which binary/source snapshot it applies to. Final compile evidence applies to the final snapshot; the full synthetic desktop-IPC initialization was run before the last adapter edit. The final binary was smoke-launched afterward, but the full IPC initialization was not repeated against that exact final hash.

## Files changed by this investigation

- `.devin/agents/handoffs/kav-onb-001-desktop-runtime.md` — this handoff.

No other source/docs files were intentionally changed by this investigation. `npm ci` and `npm run build` necessarily refreshed `desktop/frontend/node_modules` and generated `desktop/frontend/dist` artifacts as part of the explicitly requested gates.

## Commands run and principal results

### Frontend gates

Executed in `desktop/frontend`:

| Command | Result | Exact evidence / limit |
| --- | --- | --- |
| `npm ci` | exit 0 | added 456 packages, audited 463 packages, `found 0 vulnerabilities`; npm warned that `fsevents@2.3.3` has an install script not covered by allow-scripts |
| `npm run typecheck` | exit 0 | `tsc -b` produced no output |
| `npm run lint` | exit 0 | oxlint found **19 warnings and 0 errors** in 103 files; warnings were fast-refresh/export and React `set-state-in-effect` warnings, mostly generated UI components |
| `npm run test` | exit 0 | Vitest `3 passed` test files, **9 passed** tests, duration 3.12 s; tests use typed service doubles/mocks and are not real Rust IPC proof |
| `npm run build` | exit 0 | `tsc -b && vite build`; 2546 modules transformed; built in 202 ms; non-failing warning that a chunk exceeds 500 kB |

Built `dist` snapshot:

- 10 files total.
- `index.html` references `/favicon.svg`, `/assets/index-CRKYXPGk.js`, `/assets/index-CQb5hRmT.css`; all referenced files existed (`missing_index_refs []`).
- `index.html` SHA256 `32227e404c230b401e16039b76f4236b857f654e79af135ca9cdeb8ebde663bf`.
- JS bundle `assets/index-CRKYXPGk.js`, 510146 bytes, SHA256 `1b5bc6c3fe2e361573ce6fc64cc6c510cdc8c50704f490453274a15479deb830`.
- CSS bundle `assets/index-CQb5hRmT.css`, 224092 bytes, SHA256 `68131e09afb0b22e120ec7dbca6c52c8fc9d6741add20a07a17a489b7f293282`.

This proves presentation assets can build on this host. It does **not** prove production embedding in the Rust binary.

### Cargo compile and command-route evidence

Final source-snapshot gates:

- `cargo check --locked --all-targets` — exit 0. Final output reported `kavrix` library generated 6 warnings and test target 6 duplicate warnings.
- `cargo build --locked` — exit 0 in 4.28 s. Final output reported 6 library warnings.
- `target/debug/kavrix desktop --help` — exit 0 and printed:

```text
Open the Kavrix desktop application.

Usage: kavrix desktop

Options:
  -h, --help  Print help
```

Final file/binary snapshot after the last concurrent edit/build:

- `src/infrastructure/ipc/tauri.rs`, mtime `Dec 1 14:13:21 2026`, SHA256 `e6c44d2d7cb27ffc24b3c7b3662ebd084b19dcf761da1581543021e88118a9a3`.
- `src/modules/onboarding/service.rs`, mtime `Dec 1 14:10:49 2026`, SHA256 `ed7ed90e8e2cc54eb307661352756ed565eb68bdcf4144997715f39792aefe10`.
- `target/debug/kavrix`, mtime `Dec 1 14:13:33 2026`, 70984856 bytes, SHA256 `27f49d34e201974f603150250b20fc169994de45a9f36cb501da0ab78f634896`.
- `desktop/tauri.conf.json` SHA256 `8e4a3025bb9341f6a15a3e45c1c762cce45214856051b95b623e521ac7d8b3a5`.
- `Cargo.toml` SHA256 `83d9d4250e0584893e67ec2577625ae68a2c5d3cc983da4b623dc085ad96fdae`.
- `build.rs` SHA256 `536e506bb90914c243a12b397b9a998f85ae2cbd9ba02dfd03a9e155ca5ca0f4`.

`cargo build --features custom-protocol` was also tested and failed with:

```text
the package `kavrix` does not contain this feature: custom-protocol
```

That is direct evidence that the root package currently lacks the standard root feature used by Tauri codegen to select production local-asset mode.

## Configuration, icons, and compile-time context evidence

`desktop/tauri.conf.json` is valid JSON and contains the expected single-window development configuration, including:

- product name `Kavrix`, version `0.1.0`, identifier `app.kavrix.desktop`, main binary `kavrix`;
- `frontendDist: "frontend/dist"`;
- `devUrl: "http://localhost:1420"`;
- npm `beforeDevCommand`/`beforeBuildCommand`;
- restrictive CSP text, `withGlobalTauri: false`, `removeUnusedCommands: true`;
- visible `main` window sized `980x760`, minimum `760x600`;
- icons `icons/32x32.png` and `icons/icon.png`.

Tauri macro source confirms the custom config path is resolved relative to `CARGO_MANIFEST_DIR` and that config-relative paths are interpreted from the config parent. Thus `frontendDist` resolves to `desktop/frontend/dist` and icons resolve under `desktop/icons` for this layout.

Compile/codegen evidence:

- `tauri::generate_context!("desktop/tauri.conf.json")` compiled successfully.
- Generated Cargo `OUT_DIR` artifacts included a 4096-byte RGBA icon cache, the original 125-byte PNG copy, and a generated 352-byte `Info.plist` containing `CFBundleName=Kavrix` and version `0.1.0`.

Icon validation:

- both `desktop/icons/32x32.png` and `desktop/icons/icon.png` are byte-identical 125-byte PNGs, SHA256 `420915816da5c48bcca9df5b75f3573fe299f6f74aa2b5cbebc2f33c6b701a6a`;
- valid PNG signature/chunk sequence (`IHDR`, `IDAT`, `IEND`), valid CRCs, no trailing bytes;
- 32x32 RGBA, non-interlaced, expected inflated scanline length;
- alpha always 255 and only three unique RGBA colors.

The icons are structurally valid enough for compile/dev-window evidence, but they are minimal, identical, low-resolution PNGs; there is no `.icns` or high-resolution icon set. This is not packaging-quality evidence.

## Runtime launch/window evidence

### Controlled launch and native window observation

A controlled debug launch of `target/debug/kavrix desktop`:

- process stayed alive for the full observation window;
- stdout and stderr remained empty;
- the test terminated it with SIGTERM; final return code was `-15`;
- no exact `comm=kavrix` process remained afterward.

A CoreGraphics window probe during a second controlled launch reported five window entries owned by `kavrix`:

- four entries were `1470x33` at `(0,0)`;
- one entry was exactly `980x760` at `(245,92)`, alpha `1`, layer `0`, `isOnscreen: true`;
- title/name fields were absent/empty in the CoreGraphics data.

This is strong evidence that the configured native window was created on-screen in this macOS Aqua session. It is not evidence of correct pixels, accessibility, interaction, or frontend content.

### Final-binary smoke launch

After the final concurrent adapter edit and final build, the final binary SHA256 `27f49d34e201974f603150250b20fc169994de45a9f36cb501da0ab78f634896` was launched once more:

- pid `8794`;
- alive after 4 seconds;
- stdout and stderr empty;
- test-terminated with SIGTERM; final return code `-15`;
- no exact `comm=kavrix` process afterward.

The full IPC initialization evidence below was produced with the immediately prior binary SHA256 `14e655d5254ba4b346688e772ed9cd66dc5af6bab383e7bcb3dceb350cefab84`, built from adapter SHA256 `852395a7ac1a2fb1d73267389591252c17de74b959a218eed748f8a355f39915`; because the other agent subsequently edited the adapter, treat the full initialization result as strong integration evidence for the architecture but not a byte-exact proof of the final binary hash.

## devUrl / webview evidence

A temporary controlled local server bound port 1420 and served a canary page. Launching `target/debug/kavrix desktop` produced:

- one `GET /` from `::1`;
- user agent `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)`;
- desktop process stayed alive, stdout/stderr empty;
- test termination with SIGTERM, final return code `-15`;
- afterward no port-1420 listener and no Kavrix process.

This proves the debug desktop webview navigated to `devUrl` using macOS WebKit. It does not prove production embedded frontend serving.

## Real desktop IPC and synthetic initialization evidence

A controlled local server served a probe page to the real desktop webview. The probe used only synthetic passphrases and wrote only inside `target/kavrix-test-tmp/desktop-e2e-probe` with isolated `HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, and `XDG_DATA_HOME`. The server did not log request secrets.

The webview posted exactly one result after `5.347` seconds. Relevant exact results:

- `window.__TAURI_INTERNALS__` existed.
- `onboarding_status` initially succeeded:

```json
{
  "canInitialize": true,
  "message": "No existing Kavrix installation was detected.",
  "state": "not-configured"
}
```

- `onboarding_defaults` succeeded and returned absolute macOS `Library/Application Support/Kavrix` paths under the isolated synthetic home.
- `onboarding_validate_vault` succeeded with `valid: true` and no issues.
- `onboarding_validate_passphrase` succeeded with `valid: true`, `strength: null`, and no issues.
- `onboarding_validate_storage` succeeded for an isolated local vault path with `valid: true` and no issues.
- `onboarding_preview` succeeded with `valid: true`, no issues, and the expected isolated paths/profile/vault metadata.
- `onboarding_initialize` succeeded through real desktop IPC. Exact response shape included:

```json
{
  "databaseId": "dbbea29b50-6e38-476f-b71f-8bddc71e1b7f",
  "profileId": "default",
  "recoveryReady": true,
  "status": "completed",
  "storageType": "local",
  "vaultId": "vaultfe86f883-5b82-4509-927b-bed071147d0d",
  "verification": {
    "datastoreReadbackAuthenticated": true,
    "keyFileAuthenticated": true,
    "profileSelected": true,
    "recoveryKitAuthenticated": true
  }
}
```

- a second `onboarding_status` invocation after initialization returned:

```json
{
  "canInitialize": false,
  "message": "Kavrix is already configured.",
  "profileId": "default",
  "state": "configured"
}
```

Artifact inspection before mandatory cleanup found:

| Relative test artifact | Type | Mode | Bytes |
| --- | --- | --- | --- |
| `home/kavrix.key` | file | `0600` | 534 |
| `home/kavrix.key.anchor` | file | `0600` | 405 |
| `home/kavrix.recovery` | file | `0600` | 460 |
| `home/kavrix.vault` | file | `0600` | 5273 |
| `xdg/kavrix` | directory | `0700` | — |
| `xdg/kavrix/profiles.json` | file | `0600` | 441 |

The desktop process remained alive after completion and was test-terminated; stdout/stderr were empty. The probe directory was then recursively removed and confirmed absent.

This is strong evidence that custom onboarding IPC and a real local-storage initialization can execute end-to-end in the actual desktop webview using the shared Rust engine. It used synthetic secrets and isolated paths only.

## Important negative runtime finding: progress events are currently broken

In the same real-webview IPC probe, direct use of Tauri core event subscription for `onboarding://progress` failed with the exact error:

```text
event.listen not allowed. Plugin not found
```

Backend initialization still succeeded, but the frontend test suite's mocked progress behavior is not evidence of real event delivery. At present, there is no proof that the UI can subscribe to initialization progress events; the observed evidence indicates that it cannot in the tested runtime.

## Capability / least-privilege integration finding

`desktop/capabilities/default.json` is valid JSON with identifier `kavrix-onboarding`, window `main`, and permission `core:default`. However:

1. `build.rs` is only `fn main() {}` and the root package has no direct `tauri-build` build dependency.
2. No `capabilities.json` output was found in generated Tauri `OUT_DIR` artifacts.
3. The debug binary strings did not contain `kavrix-onboarding` or `core:default`.
4. The capability file's editor schema reference `../gen/schemas/desktop-schema.json` does not resolve in the repository.
5. Real custom onboarding commands succeeded even without evidence of an application ACL manifest. Tauri source shows custom application commands on local URLs are accepted when no application ACL entry exists; therefore success is **not** proof of explicit capability authorization.
6. The core event subscription failure above is consistent with capability/ACL wiring not being established, although this investigation did not isolate every possible cause.

Conclusion: the capability file exists, but least-privilege capability enforcement is not wired/proven. This is a release/security blocker for desktop claims.

## Production frontend embedding finding

The current plain Cargo-built debug binary is a development-context binary:

- Tauri source macro logic shows that when the root crate feature `custom-protocol` is absent and `devUrl` is configured, generated context uses `devUrl` rather than embedded `frontendDist` assets.
- The runtime canary probe confirmed navigation to `http://localhost:1420`.
- `cargo build --features custom-protocol` fails because the root package does not define that feature.
- `beforeBuildCommand` is a Tauri CLI orchestration setting; plain `cargo build` does not execute it.

Conclusion: `cargo build` currently compiles the desktop command and Tauri context, but it does **not** produce verified production frontend embedding/serving. The existence and correctness of `desktop/frontend/dist` is necessary but insufficient evidence. Production desktop runtime requires an explicit build-mode decision and verification.

## Incremental rebuild / asset tracking concern

The minimal empty `build.rs` emits no `cargo:rerun-if-changed` instructions. Cargo dep-info inspection did not reveal references to `desktop/tauri.conf.json`, `desktop/capabilities`, `desktop/icons`, or `desktop/frontend` in the development build artifacts. Because Tauri codegen reads config/icons in the proc-macro expansion and the current dev mode does not embed `frontendDist`, changes to those files may not reliably invalidate the Rust build.

This needs an owner decision. If `tauri-build` is adopted for capabilities and build integration, it can also supply the normal Tauri build-time tracking behavior; otherwise explicit tracking instructions are required. This concern was established by source/artifact inspection, not by a mutation rebuild experiment, because source edits were prohibited.

## Other implementation observations requiring owner adjudication

These are not all release blockers individually, but they must not be silently treated as contract-complete:

- In the final adapter snapshot, `onboarding_inspect_incomplete` is registered but deliberately returns `backend-unavailable` / `INCOMPLETE_INSPECTION_UNAVAILABLE` with a message saying it is not exposed until it can inspect real configured artifacts without fabricated inputs. Therefore one of the ten business command names exists but is not operationally implemented through desktop IPC.
- `onboarding_cancel_initialization` exists in the Rust adapter, but the visible frontend operation registry/service surface did not expose a cancellation operation during source inspection. Confirm whether cancellation is intentionally deferred or wired elsewhere.
- Compiler warnings observed during earlier snapshots included unread transport fields such as `mongo_uri` in `ValidateStorageRequest` and `recovery_file` in `RecoveryValidationRequest`; the final warning count decreased after concurrent edits, but exact semantics of those fields still need owner review.
- Initialization success mapping sets verification booleans to `true` after engine success. That may be valid if the engine only returns success after full verification, but it is not independent granular evidence from the adapter layer.
- No picker dialog was invoked because doing so could open a modal native GUI dialog and risk leaving interactive state behind.

## Explicit non-evidence / remaining verification gaps

The evidence in this handoff does **not** prove:

- production `frontendDist` embedding or local protocol serving;
- release-mode behavior or an optimized release binary;
- Tauri bundling, `.app` creation, installer behavior, signing, notarization, or icon sufficiency;
- actual rendered pixels, layout correctness, accessibility, keyboard/mouse interaction, or screenshot capture;
- CSP enforcement, navigation restrictions, remote-content isolation, or command permission denial behavior;
- progress-event delivery to the React frontend;
- cancellation behavior, picker behavior, incomplete-installation inspection behavior, or concurrent initialization behavior through desktop IPC;
- MongoDB validation/connection/storage behavior or transaction-capable integration;
- natural user window close/shutdown semantics or exit codes other than test-initiated SIGTERM;
- Linux/Windows runtime behavior, Linux webview dependencies, Windows console behavior, or cross-platform packaging;
- protection against host compromise, memory inspection, screen capture, keyloggers, clipboard capture, or other explicitly out-of-scope threats.

## Cleanup verification

After the final probes:

- no exact `comm=kavrix` process remained;
- no TCP listener remained on port 1420;
- investigation-owned directories were absent:
  - `target/kavrix-test-tmp/desktop-runtime-investigation`
  - `target/kavrix-test-tmp/desktop-ipc-probe`
  - `target/kavrix-test-tmp/desktop-e2e-probe`

Pre-existing artifacts elsewhere under `target/kavrix-test-tmp` were not created by this investigation and were deliberately left intact.

## Recommended next decisions/tasks

1. Desktop/runtime owner: integrate `tauri-build` (or an approved equivalent) so capabilities, app ACL generation, schema generation, and rebuild tracking are real rather than incidental.
2. Define and enforce the production build mode, including the root `custom-protocol` feature or another ADR-sanctioned mechanism, then verify embedded frontend serving without relying on `devUrl`.
3. Fix and prove `plugin:event|listen` for `onboarding://progress` in the real desktop webview; until then progress UI is not runtime-verified.
4. Decide whether incomplete inspection and cancellation are part of the desktop MVP; either implement/adapt them honestly or document intentional deferral in the contract/spec.
5. Replace/augment icons with packaging-quality assets and verify bundling on each claimed platform.
6. Run a final clean-worktree verification after concurrent implementation agents finish; this investigation's runtime evidence spans moving uncommitted source snapshots.
7. Update the feature specification, contract matrix, validation evidence, and unresolved-decision register only with these distinctions preserved; do not mark desktop/Tauri release verification complete on the basis of this handoff alone.
