# KAV-ONB-001 Desktop Closure Handoff

## Status

Cancellation wiring in the desktop frontend is implemented and all owned frontend gates pass. Real macOS webview IPC, narrow progress events, cancellation before datastore mutation, and a subsequent successful synthetic local initialization were demonstrated. However, the source-faithful desktop binary currently **cannot even start**: the root crate has no Tauri build-script integration and no ACL manifest, so runtime capability registration panics with `UnknownManifest { key: "core:event", available: "" }`. Production frontend embedding is likewise still blocked because the root crate has no `custom-protocol` feature passthrough and `build.rs` is empty.

No commits or pushes were made. No content edits were made to `Cargo.toml`, `Cargo.lock`, `build.rs`, `src/modules`, `src/infrastructure/storage`, or `src/infrastructure/ipc/tauri.rs`.

## Feature and scope

- Feature ID: `KAV-ONB-001`
- Owned scope used: `desktop/frontend/**`, plus read-only inspection of contracts/backend/runtime files.
- Shared-worktree caveat: `src/infrastructure/ipc/tauri.rs` continued changing concurrently. Its closure hash below is evidence of the inspected state, not a claim of ownership.

## Files changed by this desktop closure work

- `desktop/frontend/src/features/onboarding/contracts/ipc.ts`
- `desktop/frontend/src/features/onboarding/contracts/form.ts`
- `desktop/frontend/src/features/onboarding/hooks/onboarding-flow-reducer.ts`
- `desktop/frontend/src/features/onboarding/hooks/use-onboarding-flow.ts`
- `desktop/frontend/src/features/onboarding/service.ts`
- `desktop/frontend/src/features/onboarding/components/OnboardingFooter.tsx`
- `desktop/frontend/src/features/onboarding/screens/OnboardingScreen.tsx`
- `desktop/frontend/src/features/onboarding/steps/ReviewStep.tsx`
- `desktop/frontend/src/features/onboarding/service.test.ts`
- `desktop/frontend/src/features/onboarding/onboarding-flow.test.tsx`
- `desktop/frontend/src/test/mock-onboarding-service.ts`

## What changed

1. Added the backend operation mapping for `onboarding_cancel_initialization`.
2. Added cancellation sub-state to initialization state: idle, requesting, requested, failed, with a bounded safe message where applicable.
3. Added reducer actions for cancellation request started/accepted/failed. Initialization failure preserves the cancellation sub-state so the UI can reconcile truthfully.
4. Added `OnboardingService.cancelInitialization()`. It invokes `onboarding_cancel_initialization` with **no request envelope** and rejects any unexpected non-unit response as `MALFORMED_RESPONSE`; it never treats a successful cancellation request as proof that initialization was cancelled.
5. Added `cancelInitialization` to `useOnboardingFlow`, guarded so it is available only during an active initialization submission and cannot be duplicated while already requested/in flight.
6. Rewrote the footer cancellation affordance:
   - visible only while initialization is running;
   - honest labels: request/requesting/requested/retry;
   - disabled after the initialization outcome settles;
   - copy explicitly says cancellation is checked at stage boundaries and is not assumed until the initialization command finishes;
   - cancellation-request failure copy says initialization is still running.
7. Updated review failure rendering so `cancelled` is distinguished from `incomplete`/`ambiguous`, uses non-destructive presentation for cancellation, reconciles with a prior cancellation request, and does not claim deletion of pre-existing operator data.
8. Added tests for exact cancellation IPC shape, malformed cancellation responses, non-duplicate requests, cancellation UI state, secret clearing, and authoritative cancelled reconciliation.

## Frontend gate evidence

Run from `desktop/frontend` after the final edits:

- `npm run typecheck` (`tsc -b`): **PASS, exit 0**.
- `npm run lint` (`oxlint`): **PASS, exit 0**; 0 errors, 19 warnings. The warnings are the pre-existing `react(only-export-components)` warnings in `src/components/ui/*` and `react(set-state-in-effect)` warnings in `src/hooks/use-mobile.ts` / `src/components/ui/carousel.tsx`; none were introduced by the cancellation work.
- `npm run test` (`vitest run`): **PASS, exit 0**; 3 test files, **12/12 tests** passed. Relevant test names include:
  - `prevents duplicate initialization, uses narrow progress, completes only on backend evidence, and never persists secrets`
  - `requests backend cancellation without assuming cancellation until the authoritative initialization outcome`
  - `surfaces backend unavailability honestly and never enables browser-only initialization`
- `npm run build` (`tsc -b && vite build`): **PASS, exit 0**. Output includes `dist/assets/index-Z4nVM4gU.js`, 514,114 bytes, SHA-256 `b6c4a6eb00f97aa4014ac0620641ed9382cf660ab1dcac680dfff2c3bd3d2304`; `dist/index.html` SHA-256 `c445257c116705818ecd37d0a9a05889729ed6ec30c7a0ea8d1e93a10bf9724f`. The existing chunk-size warning over 500 kB remains.
- `cargo check --locked` from the repository root: **PASS, exit 0** (`Finished dev profile`). This only proves the current Rust sources compile; it does not make the desktop runtime launchable.

## Real webview probe evidence

### Important provenance caveat

The first source-faithful launch attempt failed before window creation because `build.rs` does not run `tauri-build`, so the generated context has an empty ACL manifest map. To probe the actual backend IPC and webview event path without changing source files or weakening permissions, I temporarily generated a minimal `core:event` ACL manifest from the real `tauri` crate's generated permission TOML files and placed it only in Cargo `target/debug/build/kavrix/*/out` artifact directories. This simulated the artifact that proper `tauri-build` integration would produce. No source security policy, CSP, capability file, command validation, or backend code was weakened. The temporary files were removed afterward and the binary was rebuilt without them. Therefore:

- the successful probe below is evidence for the Tauri IPC/backend/engine behavior when correct ACL build artifacts exist;
- it is **not** evidence that the current source-faithful binary launches or embeds the frontend.

### Probe method

- Real `target/debug/kavrix desktop` process on macOS.
- `HOME`, `XDG_CONFIG_HOME`, `XDG_CACHE_HOME`, and `XDG_DATA_HOME` redirected under `target/kavrix-test-tmp/desktop-closure-probe`.
- A temporary localhost probe page loaded through the actual webview dev URL and used raw `window.__TAURI_INTERNALS__.invoke` plus the real event plugin IPC.
- Synthetic sentinel passphrases only; no real secrets were used or printed.
- Initialization destinations were explicitly confined to the probe directory.

### Probe results

- `window.__TAURI_INTERNALS__` and `window.__TAURI_EVENT_PLUGIN_INTERNALS__` were present.
- User agent was the real macOS WebKit webview (`AppleWebKit/605.1.15`).
- `onboarding_status`, `onboarding_defaults`, storage/passphrase/vault/recovery validation, and `onboarding_preview` all invoked successfully; validation results were valid with zero issues and preview returned the expected local-storage plan.
- `plugin:event|listen` for `onboarding://progress` succeeded. `plugin:event|unlisten` succeeded.
- `plugin:event|emit` was denied, confirming the capability did not grant emit: `event.emit not allowed. Permissions associated with this command: core:event:allow-emit, core:event:default`.
- `onboarding_cancel_initialization` invoked successfully with no arguments and returned JSON `null`.
- The first initialization ended with authoritative structured error:
  - `category: "cancelled"`
  - `code: "CANCELLED"`
  - message: `initialization cancelled before datastore mutation; initialization-created files were removed`
- The first run emitted the first two progress events before cancellation. After the clean cancellation, the same request was retried and completed. Total observed progress events were 12: two from the cancelled attempt followed by all ten contract stages in order from the successful retry. Payloads contained only `stage`, `index`, `total`, and `message`.
- The second initialization returned `status: "completed"`, `recoveryReady: true`, and all verification booleans true: `keyFileAuthenticated`, `datastoreReadbackAuthenticated`, `recoveryKitAuthenticated`, and `profileSelected`.
- `onboarding_inspect_incomplete` failed closed as designed with `category: "backend-unavailable"` and `code: "INCOMPLETE_INSPECTION_UNAVAILABLE"`.
- Initialization artifacts created in the probe directory had owner-only modes and plausible sizes:
  - `home/kavrix.key` mode `0600`, 536 bytes
  - `home/kavrix.key.database-anchor` mode `0600`, 407 bytes
  - `home/kavrix.recovery` mode `0600`, 466 bytes
  - `home/kavrix.recovery.database-anchor` mode `0600`, 407 bytes
  - `home/kavrix.vault` mode `0600`, 5337 bytes
  - `config/profiles.json` mode `0600`, 479 bytes
- A sentinel scan of `home/` and `config/` found neither synthetic passphrase sentinel in persisted initialization artifacts.
- `statusAfter` still reported `not-configured` because the probe invoked status with an empty status request; that command does not know the per-initialization `configDir` override. This is not evidence that registry publication failed—`config/profiles.json` existed and initialization returned completed—but it is a desktop API ergonomics limitation worth recording.

## Source-faithful binary failure evidence

After removing the temporary ACL fixture and rebuilding:

- `target/debug/kavrix` SHA-256 at closure: `ec476ef3dcc20241d12725e8ba87e610849257c10fb2b8b0d7d215b6cf9491d9`
- `target/debug/kavrix desktop` exits with code **101** before serving the UI:

```text
thread 'main' panicked at .../tauri-2.13.0/src/ipc/authority.rs:180:6:
called `Result::unwrap()` on an `Err` value: UnknownManifest { key: "core:event", available: "" }
```

Supporting checks:

- `cargo check --locked --features custom-protocol` fails with exit 101: `the package 'kavrix' does not contain this feature: custom-protocol`.
- `Cargo.toml` has no root `custom-protocol` feature and no direct `tauri-build` build dependency.
- `build.rs` is exactly `fn main() {}`.

## Required production/launch fix — recommended patch, not applied

These files are outside the desktop agent's write scope, so they were not edited. The minimal coherent fix is:

### 1. Root `Cargo.toml`

```toml
[features]
custom-protocol = ["tauri/custom-protocol"]

[build-dependencies]
tauri-build = { version = "=2.8.0", features = ["codegen"] }
```

`Cargo.lock` must be regenerated/verified by the owning Rust agent even though `tauri-build` 2.8.0 already appears transitively in the lock graph.

### 2. Root `build.rs`

```rust
fn main() {
    println!("cargo:rerun-if-changed=desktop/capabilities");

    let attributes = tauri_build::Attributes::new()
        .config_path("desktop/tauri.conf.json")
        .capabilities_path_pattern("desktop/capabilities/**/*")
        .codegen(tauri_build::CodegenContext::new());

    tauri_build::try_build(attributes).expect("failed to run tauri-build");
}
```

Rationale verified from local Tauri sources:

- `tauri-build` writes `acl-manifests.json` and `capabilities.json` into `OUT_DIR`.
- `CodegenContext` writes `tauri-build-context.rs` into `OUT_DIR`.
- Moving codegen into the build script emits proper `cargo:rerun-if-changed` tracking for config, icons, and frontend assets; plain `generate_context!` does not reliably rebuild when only frontend assets change.
- `tauri-build` validates capability permissions at build time instead of allowing a runtime panic.

### 3. `src/infrastructure/ipc/tauri.rs`

Use the build-script-generated context exactly once:

```rust
let context = tauri::tauri_build_context!();
```

Then remove the explicit runtime registration block:

```rust
app.add_capability(include_str!("../../../desktop/capabilities/default.json"))
```

because the reviewed capability will already be embedded and resolved in the static context. Do not use both context-generation approaches.

### 4. Build mode and ordering consequences

- Without `--features custom-protocol`, Tauri treats the binary as dev-mode and uses `build.devUrl`; this is intentional for development.
- A production/embedded binary must be built with `--features custom-protocol`.
- `beforeBuildCommand` in `desktop/tauri.conf.json` is a Tauri CLI hook; plain `cargo build` does not execute it. The release pipeline must run `npm --prefix desktop/frontend ci` and `npm --prefix desktop/frontend run build` before the production Cargo build, or the `frontendDist` directory may be missing/stale.
- The current verification-gate ordering in `AGENTS.md` runs `cargo build --locked --release` before the frontend build. That ordering must be revisited by the orchestrator if production embedding is enabled.

### 5. Optional explicit app-command ACL hardening decision

The minimal patch above embeds the existing event-only capability. Tauri custom app commands currently rely on the no-app-manifest local fallback. If the project wants every custom command explicitly mediated by ACL, the build script can add:

```rust
.app_manifest(tauri_build::AppManifest::new().commands(&[
    "onboarding_status",
    "onboarding_defaults",
    "onboarding_validate_storage",
    "onboarding_test_connection",
    "onboarding_validate_passphrase",
    "onboarding_validate_vault",
    "onboarding_validate_recovery",
    "onboarding_preview",
    "onboarding_initialize",
    "onboarding_cancel_initialization",
    "onboarding_inspect_incomplete",
    "onboarding_pick_directory",
    "onboarding_pick_file",
]))
```

and `desktop/capabilities/default.json` must add the generated unprefixed permissions (`allow-onboarding-status`, `allow-onboarding-defaults`, `allow-onboarding-validate-storage`, `allow-onboarding-test-connection`, `allow-onboarding-validate-passphrase`, `allow-onboarding-validate-vault`, `allow-onboarding-validate-recovery`, `allow-onboarding-preview`, `allow-onboarding-initialize`, `allow-onboarding-cancel-initialization`, `allow-onboarding-inspect-incomplete`, `allow-onboarding-pick-directory`, `allow-onboarding-pick-file`). This is a coordinated security-design decision and should not be made piecemeal.

## Cleanup evidence

- Temporary probe directory `target/kavrix-test-tmp/desktop-closure-probe` was deleted. Other pre-existing directories under `target/kavrix-test-tmp` belong to concurrent work and were not touched.
- Temporary `acl-manifests.json` fixtures were removed from all `target/debug/build/kavrix/*/out` candidates.
- No `kavrix desktop` or `target/debug/kavrix` process remained.
- No listener remained on TCP port 1420.
- The probe server and desktop process were terminated; desktop stdout/stderr were empty during the successful probe.

## Closure file hashes

Hashes captured after the final gates/cleanup:

```text
7a8faf4be327e70a287ba04fb195bbb3d1bf016436ab5570870edf1b325c2645  desktop/frontend/src/features/onboarding/contracts/ipc.ts
6d72b4e8dea0084789ab266128ccb98970d3f81f42484bea336f04cb39b18c47  desktop/frontend/src/features/onboarding/contracts/form.ts
4269b3e7b94bbddfeb94822d384998aac58931c778e2e66a16668a95670a4779  desktop/frontend/src/features/onboarding/hooks/onboarding-flow-reducer.ts
ba49e05309523c1a447685eb460ec479809e30f2978d6c05823f8b015aa04f4c  desktop/frontend/src/features/onboarding/hooks/use-onboarding-flow.ts
155db2cbb85d0b64458d68a6840056dc34c8485dcde6f3daa840ce123fe9b623  desktop/frontend/src/features/onboarding/service.ts
952c71d74444d133874bc2b8970d0f9cd854ee9c85c3432e3dfb8dcffbc9a0f7  desktop/frontend/src/features/onboarding/components/OnboardingFooter.tsx
279977170f082b3c408ca50333b9a2926bb2919cf7dba26e38954921dc4e502c  desktop/frontend/src/features/onboarding/screens/OnboardingScreen.tsx
84ba183ae79b5cca6619d621043a674da2802ed47a987145fda6654fae00f140  desktop/frontend/src/features/onboarding/steps/ReviewStep.tsx
3212eeb309f0d62add1db077b5c8c0701e28ee4b40c2162155523de4b64ddfdf  desktop/frontend/src/features/onboarding/service.test.ts
34b98c0f3be4346dac70a44687bb193e4b83cf09dd4ead7a99442f18444a6dc1  desktop/frontend/src/features/onboarding/onboarding-flow.test.tsx
2b9be3679a7f930150e8b61ae05f7208e60ff357b2590f55e79bf105fbf90707  desktop/frontend/src/test/mock-onboarding-service.ts
cc79937d5644e134d8abb8a154c3e94026dd206f484843cdafda42d5e216bc6e  desktop/capabilities/default.json
8e4a3025bb9341f6a15a3e45c1c762cce45214856051b95b623e521ac7d8b3a5  desktop/tauri.conf.json
eb8ae337278c58ab80fa3ad2d0b97c5588c4f24966874d8eef4afcfef0af94e9  src/infrastructure/ipc/tauri.rs
83d9d4250e0584893e67ec2577625ae68a2c5d3cc983da4b623dc085ad96fdae  Cargo.toml
536e506bb90914c243a12b397b9a998f85ae2cbd9ba02dfd03a9e155ca5ca0f4  build.rs
```

## Honest limitations and unresolved decisions

1. The current source-faithful desktop binary is not launchable; this is a release-blocking integration defect, not a frontend cancellation defect.
2. Production embedded frontend serving remains unproven. No claim is made that `frontendDist` is embedded or served over the Tauri custom protocol.
3. The successful probe used the dev URL path in a real webview with a temporary ACL artifact; it did not render or drive the React production bundle visually.
4. No visual, accessibility, keyboard-navigation, screen-reader, or manual UX claims are made.
5. Cancellation was proven for the early pre-datastore-mutation boundary. Post-mutation `incomplete`/`ambiguous` cancellation behavior was not exercised through the webview.
6. The probe ran only on macOS. No Windows/Linux claims are made.
7. MongoDB onboarding was not exercised.
8. The status command does not accept enough context to inspect an initialization that used a per-request `configDir` override; this may matter for desktop reconciliation UX and needs a contract/backend decision.
9. The frontend production bundle is large enough to keep the existing Vite chunk-size warning; no optimization was attempted.
10. No commit, push, tag, release, or shared-contract migration was performed.
