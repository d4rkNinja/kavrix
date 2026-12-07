# KAV-ONB-001 CLI init handoff

## Scope

- Feature IDs: `KAV-ONB-001`
- Operation/contract IDs: `OP-ONB-001` through `OP-ONB-010` as described by the concurrently evolving onboarding contract; no operation implementation is claimed complete.
- Agent role: command implementation and compatibility.
- Files/areas owned: `src/commands/init/**` only. Central contract, bootstrap, modules, infrastructure, security, and desktop files were concurrently modified by other agents and were not intentionally edited by this adapter work.

## Implementation summary

Changed/created:

- `src/commands/init/args.rs` — expanded clap shape, compatibility flags, hidden advanced MongoDB flags, non-interactive/frame help, color conflict.
- `src/commands/init/model.rs` — secret-free CLI model, explicit-value mapping using clap value sources, invocation-shape validation only.
- `src/commands/init/frames.rs` — bounded strict UTF-8 newline-frame parser, CRLF normalization, exact count, maximum 1 MiB/frame and maximum 5 frames, zeroization of transport buffers.
- `src/commands/init/backend.rs` — temporary typed adapter boundary mirroring the onboarding contract, redacted errors/results/progress, and conservative `AppError` mapping.
- `src/commands/init/terminal.rs` — narrow dialoguer terminal boundary; visible and masked input are separated; scripted test terminal never touches a host terminal.
- `src/commands/init/flow.rs` — seven-step guided collection/navigation flow using backend validation/preview only; no business validation or persistence in CLI.
- `src/commands/init/output.rs` — sanitized human/progress output and exact compact machine success shape.
- `src/commands/init/service.rs` — isolated production integration seam. Because `src/modules/onboarding` and composition-root injection do not yet exist, it fails closed with typed unavailable/unimplemented failure.
- `src/commands/init/command.rs` and `mod.rs` — mode selection, installation gate, non-interactive execution, interactive execution, progress rendering, and module wiring.

Behavior implemented in the adapter:

- `--json --non-interactive` uses exact stdin frames. Legacy `--json` with piped/non-terminal stdin also selects framed machine mode. `--json` on a terminal remains guided and emits the machine success document after completion.
- MongoDB framed mode requires `--database-url-stdin`; the Mongo URL is the leading fifth secret frame. Secrets are never accepted through argv.
- Existing configured installation blocks before frames are read. Incomplete installation proceeds only when service status explicitly marks retry safe.
- Guided prompts are gated on terminal stdin/stderr. Masked input is used for passphrases/Mongo URI. Prompts/progress/completion go to stderr; stdout is reserved for final outcome.
- Progress is rendered only from backend events; there are no timers or simulated stages.
- `--legacy` fails closed as unimplemented rather than claiming legacy v2 parity.
- Legacy `--collection` is treated as the vault collection only when explicitly supplied, and conflicts with explicit `--vault-collection`; this is a documented adapter compatibility assumption.

## Evidence

Commands run and results:

- Temporary baseline-overlay compile copy under `target/kavrix-test-tmp/init-adapter-compile`: `cargo check --all-targets` — passed.
- Same copy: `cargo clippy --all-targets -- -D warnings` — passed.
- Same copy: `cargo test --locked --lib` — 76 passed, 0 failed.
- Same copy final adapter subset: `cargo test --lib commands::init` — 41 passed, 0 failed.
- `rustfmt --edition 2024 --check src/commands/init/*.rs` — passed with no diff output.
- Temporary copy and artifacts were removed; `test ! -e target/kavrix-test-tmp/init-adapter-compile` passed.

Actual repository gates at handoff time:

- `cargo check --locked --all-targets` — failed before crate tests/release evidence because concurrent non-init infrastructure changes are incomplete: missing `infrastructure::crypto::SealedEnvelope`, missing `std::io::Read` import for `.bytes()` in `src/infrastructure/filesystem/mod.rs`, and a `dyn LockGuard` debug/test compile error.
- `python3 -B scripts/check-module-boundaries.py` — failed only on concurrent files outside this scope: `src/modules/database/crypto.rs:317` and `src/modules/database/documents.rs:440` reference `infrastructure` from `modules`.
- Full fmt/check/clippy/test/build/docs/desktop/audit/deny gates were not run or did not produce valid evidence because central compilation and concurrent work are incomplete.

Evidence limits: the compile/clippy/test evidence used a temporary baseline overlay containing HEAD plus the owned init adapter and `dialoguer` because the real worktree cannot currently compile. This validates adapter type correctness and unit behavior against the baseline architecture, not integration with the unfinished concurrent service/platform changes.

## Security and compatibility

- Secret transport uses zeroizing `SecretString`/buffers. Residual copies from dialoguer/terminal/OS remain documented residual input risk.
- Adapter does not compare passphrases, enforce strength, validate MongoDB names/transport, inspect filesystem installation state, or persist anything.
- Error/frame messages do not echo secret input; tests use synthetic canaries only.
- Output sanitizes control content. Dynamic host/service strings are bounded at the error boundary.
- No real initialization can occur until the service seam is wired; the command fails closed. This is not operational feature completion.
- No legacy v2 parity is claimed. `--legacy`, legacy frame versions, and legacy guided edge behavior remain unsupported.
- `--no-tui`, `--ascii`, `--no-splash`, and `--no-mouse` are accepted compatibility flags but do not materially alter the line-guided adapter beyond ASCII/plain output; there is no full-screen TUI in this implementation.

## Documentation/status updates

- Documents updated by this adapter: none; documentation ownership was outside the assigned command-folder scope.
- Feature status now: adapter implemented but service integration blocked/unverified. Do not mark `KAV-ONB-001` operational, verified, compatible, or complete from this work alone.

## Remaining work

- Implement/publish `modules::onboarding` and composition-root injection for secret-bearing typed operations. Replace only `src/commands/init/service.rs` internals with the real mapping; do not construct infrastructure in the command adapter.
- Resolve the command-invocation/service-registry mismatch: the generic secret-free `FeatureService` path cannot carry passphrases/Mongo URI.
- Reconcile exact backend type names/error categories/progress schema with the real service contract rather than keeping adapter-local mirror types indefinitely.
- Central agents must fix current infrastructure compile errors and module-boundary violations before real gates can run.
- Re-run all mandatory gates after integration. Then perform real CLI runtime smoke tests for interactive and framed flows using disposable repository-local profiles/paths.
- Review focus: exact exit-code mapping, legacy `--collection` compatibility decision, frame-count behavior for legacy `--json`, field-level navigation after cross-field validation, and whether interactive `--json` final output is the desired product behavior.
