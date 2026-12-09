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
