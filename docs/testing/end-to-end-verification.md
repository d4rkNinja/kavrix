# End-to-end verification

Evidence-bound record for the 2026-12-09 complete UI/engine integration
audit (Windows host, branch `main-rust`). Claims below distinguish what was
executed from what remains blocked.

## Executed evidence

### Automated suites (fresh runs, this audit)

| Suite | Result |
|---|---|
| `cargo test --locked --lib` | 418 passed, 0 failed, 1 ignored (MongoDB live test) |
| `cargo test --locked --test cli_blackbox` | 17 passed, 0 failed (after gating two Unix-only `/bin/sh` scenarios on `#[cfg(unix)]`) |
| Frontend vitest (`npm run test` equivalent) | 314 passed (311 pre-existing + 3 new storage-service tests), 40 files |
| `cargo clippy --locked --all-targets -- -D warnings` | clean |
| `cargo fmt --all -- --check` | clean |
| `cargo build --locked --release` | ok (31 MB binary) |
| `scripts/check-module-boundaries.py` | passed |
| `scripts/check-docs.py` | passed |
| `scripts/check-ui-anti-slop.py` | passed (exit 0) |
| Frontend `tsc -b` | clean |
| Frontend lint (oxlint) | 0 errors, 402 warnings (shadcn restyle advisories, pre-existing) |
| Frontend production build (vite) | ok; `dist/` contains only `index.html` entry — dev mock IPC verified absent from bundle |

### Live release-binary lifecycle (Windows, `node.exe` child)

Executed against `target/release/kavrix.exe` with isolated synthetic vault
under `target/kavrix-test-tmp/e2e-manual2/`:

1. `init` (file datastore, stdin frames) → `status:completed`, authenticated
   readback verification true.
2. `add E2EAPI --value-stdin` → credential receipt with stable ID + revision.
3. `get E2EAPI` (masked default) → redacted field state, canary absent.
4. `project create Demo`, `env create Demo dev`,
   `env variable add API_TOKEN --credential-id … --field-key value --required`
   → receipts with revisions.
5. `run --dry-run --confirm` → secret-free plan (counts/source kinds only),
   canary absent.
6. `run` without `--confirm` → `CONFIRMATION_REQUIRED` (exit 17), no execution.
7. `run --confirm` with child printing the secret → completed, stdout
   `[REDACTED]`, canary absent from output.
8. `usage list --executions` → records for both runs with durations/exit codes.
9. Wrong passphrase → `AUTHENTICATION_FAILED` (exit 10).
10. Canary scan of all vault artifacts → no plaintext leaks.

Performance spot measurements (release binary, fresh process): `--version`
104 ms, `--help` 104 ms, `frames init` 90 ms.

### Desktop dev preview smoke

`vite --port 5199` served `preview.html` (HTTP 200) — the dev-only browser
preview entry. Production `vite build` emits only `index.html`; the mock IPC
module is reachable solely through `preview.html`.

## Not verified / blocked (honest limits)

- **Native Tauri window visual inspection:** not performed. The audit shell
  cannot drive the desktop webview/window manager; visual claims rest on
  jsdom component tests, the design-token/anti-slop checks, and source
  review — not screenshots at 800×600…1920×1080.
- **Live MongoDB transaction test:** blocked — no `mongod` binary available
  on this host. The one ignored lib test requires `KAVRIX_MONGOD`. MongoDB
  adapter behavior is covered by unit/transport tests only in this audit.
- **`cargo audit` / `cargo deny`:** not installed in this environment;
  recorded as skipped, not passed.
- **Interactive Ratatui PTY session:** rendering is covered by 28
  `TestBackend` buffer tests and interaction unit tests; no live PTY
  drive-by was performed in this audit.
- **Cross-interface desktop↔CLI/TUI live drive:** the shared-service path is
  proven by raw mock-runtime IPC probes, jsdom service tests, and the live
  CLI lifecycle; a human moving the same vault between the running desktop
  app, TUI, and CLI was not executed headlessly.

## Cross-interface persistence scenarios

| Scenario | Status |
|---|---|
| A. Desktop→CLI (create vault/credential/project via desktop, read via CLI) | Implemented but not fully verified — IPC→service→storage path proven by probes + tests; live desktop drive blocked (above) |
| B. CLI→TUI (create via CLI, view/edit in TUI, verify via CLI) | Implemented but not fully verified — TUI calls the same services with fresh reads; no PTY drive |
| C. TUI→Desktop (project/env via TUI, execute in desktop, check usage) | Implemented but not fully verified — both call `ExecutionService` with `request_source` attribution; no live cross-drive |
| D. Concurrent interfaces (same DB, revision conflicts) | Implemented — revision preconditions + fail-closed conflicts covered by engine/black-box tests; live two-process drive not executed |

CLI-internal lifecycle (init→credential→project→env→reference→execute→usage)
is **Implemented and verified** on Windows per the live run above, and on
Unix by the `#[cfg(unix)]` black-box scenarios (not executed on this host).

## 2026-12-10 Projects sidebar/dashboard follow-up evidence

Freshly executed on the same Windows host after the Projects dashboard/sidebar
changes:

- `npm --prefix desktop/frontend run typecheck` — clean.
- `npm --prefix desktop/frontend run lint` — exit 0; warnings remain dominated
  by pre-existing shadcn restyle advisories in `UsageScreen.tsx` and sidebar
  primitive composition sites. No lint errors.
- Full frontend Vitest suite — 539 passed, 0 failed across 60 files.
- `npm --prefix desktop/frontend run build` — production build succeeded.
- `cargo fmt --all -- --check`, `cargo check --locked --all-targets`, and
  `cargo clippy --locked --all-targets -- -D warnings` — clean.
- `cargo test --locked` — 437 lib tests passed plus 17 CLI black-box and
  2 organization parity tests; 1 MongoDB live test remains ignored pending
  a real server.
- `cargo build --locked --release` — succeeded.
- Python documentation/module/anti-slop gates — blocked on this host because
  both the `python3` launcher and the configured Python 3.13 executable are
  unavailable; this is recorded as an environment failure, not a pass.
- `cargo audit` and `cargo deny` — blocked because neither cargo subcommand
  is installed; recorded as an environment failure, not a pass.
- Browser dev-preview inspection of the Projects mode — sidebar hierarchy,
  expanded environments, collapsed rail, dashboard sections, filters, and
  management footer rendered without overlap in the inspected dark layout.

The added sidebar behavior covered by component tests includes lazy expansion,
search reveal/clear, external selection synchronization, context-menu action
emission, keyboard traversal, and vault-scoped expansion persistence. Live native Tauri-window visual inspection (as opposed to the dev-preview browser inspection above), live cross-interface navigation, and native mouse back/forward verification remain unverified for the same environment
reasons recorded above; the back/forward implementation is shell-state logic
and is not claimed as platform-verified.

## 2026-12-10 input-selection system audit evidence

Fresh evidence for the shared picker/input-selection work:

- `npm --prefix desktop/frontend run typecheck` — clean.
- `npm --prefix desktop/frontend run lint` — exit 0 with no lint errors;
  pre-existing warning volume remains.
- Targeted picker/dialog tests — 36 passed across `pickers.test.tsx`,
  `ProjectDialog.test.tsx`, and `TagEditorDialog.test.tsx`; `PathInput` tests
  passed separately.
- `npm --prefix desktop/frontend run build` — production build succeeded.
- `cargo check --locked --all-targets` and
  `cargo clippy --locked --all-targets -- -D warnings` — clean.
- `cargo test --locked` — 437 library tests, 17 CLI black-box tests, and 2
  organization parity tests passed; 1 MongoDB live test remains ignored.
- `cargo build --locked --release` — succeeded after the picker IPC change.
- Full frontend Vitest suite — 543 passed, 0 failed across 61 files.
- Mechanical production audit found no remaining `<Input>` usage whose
  surrounding field is an entity color or icon identifier and no native
  `date`/`datetime-local`/`time`/`color` input in production features outside
  the shared pickers. The full audit inventory is recorded in
  `docs/engineering/input-selection-audit.md`.

The first full frontend Vitest run completed 541/543 tests with two onboarding
flow tests timing out under the full parallel suite; rerunning that file alone
passed all 20 tests, and the subsequent full suite passed all 543 tests across
61 files. Native file/dialog behavior itself remains unverified because jsdom
and the audit shell cannot drive the platform picker; Rust transport shape,
component behavior, and production-build integration are verified instead.

## 2026-12-11 final Windows dual-entry-point and updater evidence

Fresh evidence for the unsigned test installer built after the final updater,
About, opener-capability, installer-hook, and dependency fixes:

- `cargo fmt --all -- --check`, `cargo check --locked --all-targets`, and
  `cargo clippy --locked --all-targets -- -D warnings` passed.
- `cargo test --locked` passed 444 library tests (1 ignored), 18 CLI
  black-box tests, and 2 organization parity tests.
- `npm --prefix desktop/frontend ci` passed with 0 reported vulnerabilities;
  typecheck passed; the full frontend suite passed 64 files/561 tests; the
  production build passed with the existing large-chunk warning; lint exited 0
  with non-failing warnings.
- `cargo audit --file Cargo.lock` exited 0 after the `serde`/`serde_json`
  security update; allowed transitive warnings remain documented in the
  validation register. `cargo deny --locked check all` exited 0 for
  advisories, bans, licenses, and sources.
- Module-boundary, documentation-consistency, anti-slop, release-workflow YAML,
  and production-bundle mock-marker checks passed.
- The final unsigned NSIS artifact is recorded with hashes in
  `docs/engineering/validation-evidence.md`. It installs both synchronized
  binaries, creates shortcuts to `kavrix-desktop.exe` without arguments,
  refuses installation while the installed CLI is running without killing it,
  retries successfully after the CLI closes, preserves encrypted onboarding
  artifacts byte-for-byte across a same-version reinstall, and removes the
  payload, shortcuts, and registry entry on silent uninstall.
- The installed console `kavrix.exe` completed isolated non-interactive CLI
  onboarding and authenticated verification with zero stderr bytes. Help and
  frame documentation for non-GUI onboarding were verified on the installed
  artifact.
- The installed windowed `kavrix-desktop.exe` was exercised through Windows UI
  Automation against the real production WebView2 window using isolated
  repository-local home/config/data directories. The unlock screen accepted
  the synthetic passphrase, the workspace opened, Application menu → About
  rendered version/update/maintainer/license information, Copy System
  Information produced sanitized clipboard content, and Application menu →
  Updates rendered the preferences plus the honest unsigned-updater message.
  stdout/stderr remained empty.
- CDP was not used in the final production smoke. Release builds disable
  WebView2 devtools, so a remote-debugging endpoint is correctly absent from
  the production artifact. Direct renderer-to-plugin opener denial for a
  disallowed URL therefore remains static ACL/source plus raw IPC probe
  evidence rather than production-window runtime evidence in this snapshot.
- A plaintext canary scan after both CLI onboarding and the desktop UIA
  workflow found neither synthetic passphrase in generated files under the
  isolated run root, including WebView2 profile data.

Remaining limits are unchanged and important: this artifact is unsigned,
updater signing is intentionally unconfigured locally, no signed end-to-end
update or tag-run release workflow was executed, no Linux/macOS runtime
evidence exists for this build, no interactive Windows PTY onboarding evidence
exists, no live MongoDB test was rerun, external browser completion was not
tested, and complete production-webview business workflows remain untested.
