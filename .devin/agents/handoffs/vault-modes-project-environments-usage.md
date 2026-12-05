# Dual-mode vault/project/environment/usage handoff

Implemented in this session:

- additive encrypted vault schema version 4 collections for product Projects, dynamic Environments, usage events, and execution records;
- project/environment services over the existing authenticated revision-checked credential vault mutation path;
- strict dotenv parser/import, comparison, validation, credential-reference resolution, and direct-value support;
- managed shell-free execution with ordered multi-environment layering, a secret-free dry-run preview sharing the same resolver as real runs, minimal child environment, timeout termination, captured-output bounds/redaction, child signal classification, and CLI exit mirroring in text and JSON modes;
- CLI command families `project`, `env`, `usage`, plus real typed `run` behavior (including fail-closed `--agent` and `--secret` flags);
- full typed Tauri IPC for project/environment/usage mutation and detail operations, registered in the invoke handler, `build.rs`, and least-privilege capabilities;
- desktop React dual-mode workspace (mode switcher, Projects workspace, global Usage screen) and a Ratatui `[ Credentials ] [ Projects ]` workspace switcher with Projects and Usage views;
- strict non-secret project configuration discovery/writing for JSON plus a conservative YAML subset, exposed inward through `ProjectConfigSource`;
- impact analysis at `docs/architecture/dual-mode-impact-analysis.md`.

Important incomplete/non-verified scope:

- authenticated agent execution, policy/grant/approval/session broker behavior remains fail-closed and is not operational;
- environment revision history is a bounded summary projection, not a complete immutable per-variable history;
- MongoDB, Windows, Linux, packaging, and cross-platform process evidence were not newly verified;
- desktop behavior is covered by frontend typecheck/lint/tests/build with mock services; live Tauri runtime evidence is still missing;
- the Ratatui work is covered by unit tests and `cargo test --locked --lib`; interactive terminal capture evidence was not produced;
- legacy project contexts were intentionally preserved as compatibility data rather than migrated;
- full legacy policy engine semantics remain unimplemented.

Verification evidence gathered (macOS, 2026-12-05):

- `cargo fmt --all -- --check` passed;
- `cargo clippy --locked --all-targets -- -D warnings` passed;
- `cargo test --locked` passed: 363 lib tests (1 ignored), 21 CLI black-box tests, 2 org-parity tests;
- `python3 -B scripts/check-module-boundaries.py` passed;
- `python3 -B scripts/check-docs.py` passed;
- frontend `typecheck` passed, `lint` passed with 0 errors (54 warnings), `test` passed 21 files / 217 tests, `build` passed;
- `cargo build --locked --release` result is recorded separately in the task log.

No commit or push was performed.
