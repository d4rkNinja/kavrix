# Production hardening and performance handoff

## Scope

Full-codebase hardening and performance pass over the Rust engine, CLI,
Ratatui TUI, Tauri IPC, and React desktop frontend on branch `main-rust`.
Work was performed in the existing working tree, which already contained
uncommitted user work for dual-mode vault, project, environment, and usage
features. Nothing was committed or pushed.

## Changes in this wave

### Storage and engine

- `DatabaseStorePort` gained snapshot reads (`read_database_with_vaults`,
  `read_database_and_vault`) with narrow default implementations.
  `FileDatabaseStore` overrides them to parse the encrypted container once.
  Unlock, authenticated payload reads, anchor publication, and bootstrap
  reconciliation use them. One unlock now reads the container once instead of
  three times; one authenticated read once instead of twice.
- `DatabaseVaultRead::Found` boxes its documents to keep the result enum small.
- `resolve_item` stops at the second match and uses hash sets for structured
  context/group lookups.
- `list_credentials` normalizes the query once, precomputes tag and group
  indexes, and now honors `case_sensitive` (the documented `--case-sensitive`
  flag on `kavrix ls` previously was silently ignored).
- Environment mutations no longer clone the whole decrypted payload; they
  receive borrowed slices of the records they may inspect.
- `append_event` inserts usage events at their sorted position instead of
  re-sorting the bounded vector, with a repair sort for legacy unordered data.
- `kavrix run` no longer keeps a second copy of every secret when output is not
  captured.
- Managed execution spawns children through the `ProcessRunner` port owned by
  `modules/execution/process.rs`, implemented by
  `infrastructure::process::LocalProcessRunner`, and injected from
  `bootstrap`. The port exposes a running-child handle (piped readers,
  non-blocking exit observation, process-group termination, blocking wait);
  argv-only spawning, environment clearing, secret injection, piping, and Unix
  process-group control stay in the adapter.

### CLI and TUI

- `cli::run_lazy` parses before bootstrapping; help, version, and parse errors
  never compose `AppContext`. Tests assert zero bootstrap for those routes and
  exactly one for executable routes.
- TUI idle polling waits until the idle-lock deadline and redraws only on
  dirty state.
- Nineteen TUI actions that refreshed the list and then details (two full
  vault decrypts) now use `refresh_list_and_details`, which reloads details
  only when the freshly read page shows a new id or revision.
- Search typing is debounced (150 ms) in the event loop instead of performing
  a full vault read per keystroke.
- `kavrix item history list|show|restore` now call the existing authenticated
  history service instead of the deferred wrapper; restore requires
  `--yes` or an interactive confirmation.

### Composition root

- The TUI, the desktop organization IPC state, and the migrate adapters now
  resolve their services from the `bootstrap` registry instead of constructing
  them in adapters.

### Desktop

- Post-unlock screens are lazy-loaded with `Suspense`; the startup JavaScript
  chunk fell from 989.52 kB to 458.24 kB raw (286.28 kB to 143.42 kB gzip).
- Startup resolves onboarding status and vault lock status concurrently.
- Vault inventory loads once per service instead of on every list refresh.

## Measurements

See `docs/performance/benchmark-results.md`. Highlights: CLI medians fell from
5.05–6.30 ms to 4.9–5.1 ms (roughly 0.3–0.5 ms less work above the spawn
floor, about 10%), startup JS fell about 49% gzip, and the release binary
shrank 295,184 bytes.

## Verification

Final gate after the last edit (exit code 0):

- `cargo fmt --all -- --check`: passes.
- `cargo clippy --locked --all-targets -- -D warnings`: passes.
- `cargo test --locked`: passes. Library suite: 389 passed, 1 ignored. CLI
  black-box suite: 21 passed. Organization parity: 2 passed. Doc-tests: 0.
- `scripts/check-module-boundaries.py`, `scripts/check-docs.py`,
  `scripts/check-ui-anti-slop.py`: pass.
- Frontend typecheck, lint (0 errors, 53 pre-existing warnings), 232 tests,
  and production build: pass.
- `cargo audit --file Cargo.lock`: passes with 4 allowed warnings (unmaintained
  `paste`; `lru` unsoundness advisories). `cargo deny --locked check all`:
  advisories, bans, licenses, and sources all ok.

## Remaining work (from the independent audits)

Production-completeness audit findings, none of which are fake-success paths:

1. Session/keychain has a port but no implementation.
2. Policy and grant evaluation are absent while execution proceeds; a real
   engine needs a product decision on policy shape and grant consumption.
3. 57 of 191 executable CLI routes return a typed unimplemented error.

Performance items deliberately deferred:

- In-memory decrypted payload cache (needs a security review of invalidation
  and zeroization).
- Projecting list rows only for the requested page (changes which malformed
  item fails a list call; needs a fail-closed decision).
- Execution lifecycle batching (one `kavrix run` still does several reads and
  six mutations).
- Command adapters that read details before mutating (two decrypts).
- Tauri invoke message clone, React row memoization, and 10 ms supervision
  polling.

## Next steps

1. Decide policy/grant and session/keychain scope, then wire or remove the
   surface.
2. Consolidate duplicated profile-registry, passphrase, label, and field
   coercion helpers into single owners.
3. Run `cargo audit` and `cargo deny` on a host where they are installed.
4. Obtain MongoDB and Windows platform evidence before making claims about
   those paths.
