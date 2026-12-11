# Kavrix engineering guide

## Mission

Kavrix is a production-oriented, local-first secrets firewall for developers,
applications, and AI agents. Encrypted vault storage is infrastructure behind
scoped secret execution, policies, grants, and agent brokers. The product and
terminal command are both named `kavrix`.

The repository is Rust-native on this branch. The former Node.js/TypeScript
implementation remains migration evidence on the preserved legacy `main`
branch and in read-only snapshots; do not reintroduce Node.js, npm, pnpm, or
TypeScript application code outside the approved `desktop/frontend/` presentation
workspace governed by ADR 0007.

The Rust implementation is a Phase 1 architectural foundation and development
preview. Do not describe it as production-ready or as a compatible replacement
until the legacy compatibility fixtures, product workflows, platform matrix,
and release gates are implemented and verified.

## Non-negotiable architecture

- Exactly one Cargo package and one shared Rust application engine.
- Exactly two executable targets approved by ADR 0010: the console CLI/TUI
  entry point `kavrix` at `src/main.rs` and the windowed desktop entry point
  `kavrix-desktop` at `src/desktop-main.rs`. No other executable targets.
- Exactly one root `Cargo.toml` and one committed `Cargo.lock`.
- No internal Cargo workspace and no internal Kavrix crates.
- No separate CLI backend, engine, agent, TUI, server, or daemon executables.
- Internal functionality is organized as a modular monolith under `src/`.
- Every executable CLI command and executable subcommand has its own dedicated
  folder under `src/commands/` matching its command route.
- CLI parsing and dispatch are centralized; command handlers are thin adapters.
- CLI, TUI, agent, backup, recovery, and future interfaces reuse the same
  business services. Never duplicate business rules in interface code.
- Do not create empty modules, placeholder files, fake security operations,
  or features that falsely report success.

## Internal module boundaries

The architectural dependency direction is acyclic:

1. `core` owns application lifecycle, contracts, cross-cutting errors, and
   fundamental types. It must not depend on interface, infrastructure, or
   feature modules.
2. `shared` owns genuinely reusable business-independent validation,
   serialization, formatting, time, identifiers, and path utilities. It must
   not become a miscellaneous dumping ground.
3. `security` owns cross-cutting secret protection, redaction, authorization
   vocabulary, and identity primitives. It must not perform vault I/O.
4. `modules` owns feature business rules and services for vaults,
   credentials, profiles, policies, grants, sessions, agents, execution,
   audit, backup, and recovery. It must not depend on CLI, presentation, or
   concrete infrastructure implementations.
5. `config` owns non-secret configuration/profile schema, validation, and
   precedence. It never stores passphrases, MongoDB URIs, tokens, portable
   keys, recovery keys, or decrypted values.
6. `infrastructure` owns cryptography, storage, protected filesystem
   operations, locking, process execution, keychains, IPC, and platform
   implementations. Feature adapters may implement contracts exposed inward,
   but business modules must not depend outward on concrete adapters.
7. `presentation` owns terminal rendering, output envelopes, prompts, and
   future TUI interaction types. It must not own authorization or persistence.
8. `commands` owns command-specific argument mapping, use-case invocation,
   and output mapping only.
9. `cli` owns centralized parser registration, dispatch, and exit-code
   mapping.
10. `bootstrap` is the composition root and is the only module allowed to
    wire concrete infrastructure implementations into business services.

Do not use global mutable singletons, unrestricted service locators, hidden
process-global state, or environment mutation inside business logic. Construct
dependencies explicitly in `bootstrap` and inject only what each service needs.

## Security rules

- Never persist, transmit, log, render by default, or place in process
  arguments any plaintext portable key, passphrase, recovery key, device
  token, root/group/item key, broker token, session material, or decrypted
  credential value.
- Use reviewed cryptographic libraries and versioned authenticated envelopes.
  Do not invent primitives or add fake/placeholder cryptography.
- Secrets use explicit zeroizing types where possible. Document residual copies
  created by operating systems, keychains, process environments, terminals,
  allocators, crash artifacts, swap, or child processes.
- Terminal output is hostile. Sanitize ANSI/OSC/C0/DEL/C1 control content and
  mask sensitive values by default.
- Secret input is limited to masked prompts, protected key files, native
  keychains, or documented stdin-frame contracts.
- MongoDB is zero-knowledge storage. Storage adapters must be structurally
  unable to decrypt vault records.
- Authorization, storage, parsing, migration, file permissions, and recovery
  fail closed on malformed input, ambiguity, corruption, or unsafe state.
- Do not claim protection against privileged or same-user host compromise,
  keyloggers, memory inspection, screen/clipboard capture, or malicious
  authorized child processes.
- Process execution is process hygiene, not sandboxing. Use argv arrays and
  never invoke a shell for secret-bearing execution.

## Rust standards

- Rust edition 2024; documented MSRV is the package `rust-version` and the
  development toolchain is pinned in `rust-toolchain.toml`.
- Safe Rust is mandatory. Do not introduce `unsafe`.
- Use typed `thiserror` errors at module boundaries. Do not panic in normal
  production paths and do not use careless `unwrap`/`expect`.
- Use structs and `impl` blocks for stateful cohesive services, private fields
  by default, explicit constructors, and narrow visibility (`pub(crate)` or
  private where possible).
- Use traits only for genuine substitution boundaries. Avoid Java/C#/TypeScript
  inheritance emulation and speculative abstraction.
- Prefer synchronous Rust. Do not add Tokio or another async runtime unless a
  concrete integration (for example the official MongoDB driver) requires it
  and an ADR approves the trade-off.
- Minimize dependencies, enabled features, allocation, cloning, startup work,
  and dynamic dispatch. Exact dependency versions and the lockfile are required.

## Verification gates

Before claiming a change complete, run the single-package gates:

```sh
cargo fmt --all -- --check
cargo check --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release
python3 -B scripts/check-module-boundaries.py
python3 -B scripts/check-docs.py
python3 -B scripts/check-ui-anti-slop.py
npm --prefix desktop/frontend ci
npm --prefix desktop/frontend run typecheck
npm --prefix desktop/frontend run lint
npm --prefix desktop/frontend run test
npm --prefix desktop/frontend run build
cargo audit --file Cargo.lock
cargo deny --locked check all
```

A missing lockfile, source target, boundary script, documentation-consistency script, or tool is a failed gate;
do not silently remove the gate. Cross-platform claims require evidence from
the claimed platform. MongoDB claims require a real transaction-capable
integration test. Windows ACL/process claims require native Windows evidence.

All test artifacts must remain inside the repository, normally under
`target/kavrix-test-tmp/`, and tests must clean up their generated data. Do
not write test data to real home/config directories or arbitrary external
temporary locations.

Do not weaken validation, tests, cryptographic parameters, permissions,
schemas, resource bounds, or assertions merely to make a gate pass.

## Build artifact hygiene

Build output can grow quickly because this single package compiles debug,
test, and release artifacts into `target/`. Before creating a fresh desktop or
release build, measure project-local build usage with `du -sh target
desktop/frontend/dist` and remove stale project-local artifacts when they are
no longer needed: `cargo clean`, `desktop/frontend/dist`,
`desktop/frontend/node_modules/.vite`, and temporary app bundles under
`target/desktop-test/`. Do not clean while compilation, tests, or a running
desktop binary are using those artifacts. Never treat user vaults, key files,
recovery kits, profiles, or global shared dependency caches such as
`~/.cargo` or the npm cache as disposable build artifacts. After cleaning,
rebuild only the artifacts required for the requested verification and record
the before/after disk usage when the cleanup was user-visible.

## Documentation and release discipline

Documentation must distinguish implemented, verified, deferred, and planned
behavior. Never document an unimplemented command as operational. Preserve the
legacy command inventory and explicitly record intentional compatibility
changes. Do not push, tag, publish, or create releases without explicit user
authorization.

## Permanent engineering operating system

This root guide is the entry point, not the complete operating system. Before modifying the project, agents must also read:

1. `rules/00-source-of-truth.md` and the numbered rule relevant to the task.
2. The applicable feature specification in `docs/features/`.
3. The relevant contracts in `docs/contracts/`.
4. The relevant migration/security/ADR documents.
5. The applicable canonical skill in `.factory/skills/<skill-name>/SKILL.md`.
6. The assigned canonical role and pipeline in `.factory/droids/`.

Feature implementation follows `.factory/pipelines/feature-development.md`. Use the feature identifiers in `docs/product/feature-catalog.md` in tasks, tests, implementation notes, and documentation updates. Do not invent alternate architecture patterns, duplicate application services, bypass authorization to make tests pass, expose incomplete security functionality as working, or mark a feature verified without evidence.

### Subagent delegation policy

Follow `rules/12-agent-orchestration-rules.md` whenever subagents are used. Use subagents deliberately, not as default fan-out. At most three subagents may be concurrently active in total, including foreground and background agents. Parallel write scopes must be disjoint.

For lightweight bounded tasks, use project role profiles pinned to `swe-2-flash-medium` (SWE-2 Flash). Heavyweight tasks use `heavy-task-agent`, pinned to `swe-2-1-max` (SWE-2.1 Max), with the canonical role file named in the delegation prompt. Do not use `subagent_general` for write-capable project delegation because it inherits the parent model instead of this routing policy.

### Interface expansion decision boundary

The product direction includes a future Ratatui TUI and a Tauri/React desktop interface over the same Rust engine. ADR 0007 approves Node/npm and TypeScript only inside `desktop/frontend/` as presentation assets. React remains frontend interface assets only and never a second business engine. ADR 0006 accepts the single-package Tauri desktop onboarding shell; desktop runtime, packaging, production embedded-frontend behavior, and platform support remain evidence-bound and must not be claimed beyond recorded verification.

### Interface design rules

Desktop and TUI presentation changes must follow `docs/design/` (design
system, desktop/TUI guidelines, typography, spacing, component usage,
interaction patterns) and `docs/engineering/ui-anti-slop-rules.md`
(AS-001..AS-020). Use shadcn/ui + Lucide on desktop and the centralized
Ratatui theme vocabulary in the TUI; never add a second UI library, decorative
emoji, fabricated counts or security status, placeholder interactions, or
color-only state. Review every touched screen against
`docs/engineering/ui-review-checklist.md` and keep the audit inventory in
`docs/engineering/ui-component-consolidation.md` current.

Permanent presentation rules:

- One primary heading per page. Headers state place and purpose, not
  marketing; breadcrumbs and location text are not additional headings.
- One surface level per region. Never nest cards inside cards or wrap every
  field in its own bordered box; use spacing, dividers, and metadata lists.
- No decorative gradients, glows, blur, pulsing dots, or emoji. Motion is
  limited to a short, reduced-motion-aware transition that conveys a real
  state change, and it never masks sensitive content.
- No badge spam, fake metrics, sample charts, or placeholder values. Every
  number, chart, and status traces to a service response.
- No permanent execution or build panel. Command construction opens on intent
  in a sheet or dialog, and exactly one editor is authoritative for a command.
- Use the 4px spacing scale and centralized typography/color tokens. No raw
  palette utilities, arbitrary pixel font sizes, or per-screen literal colors.
- Controls are real: no dead buttons, fake counts, or interactions that only
  appear to work.
- Every list has honest loading, empty, filtered-empty, and error states. A
  filtered-empty state offers to clear filters instead of claiming the vault
  is empty.
- Compact and collapsed navigation keeps every destination reachable (icons
  with tooltips at minimum) and marks the current item with
  `aria-current="page"`.
- Technical identifiers and cryptographic detail are disclosed on request,
  never in the primary view.

### Interface integration rules (INT-001..INT-015)

These permanent rules bind every interface (CLI, Ratatui TUI, Tauri desktop)
and are detailed in `docs/engineering/interface-integration-rules.md`:

- INT-001: Implement every business operation in the shared Rust engine.
- INT-002: Every visible interface action must invoke a real supported operation.
- INT-003: Never ship mocked production functionality. Mocks live only in
  tests and the explicitly dev-only browser preview (`preview.html` +
  `src/dev/mock-ipc.ts`), which is never part of the production bundle.
- INT-004: Never report successful mutations before actual operation completion
  and persistence. Frontend state changes are not business success.
- INT-005: Verify persistence independently of frontend state (read back
  through the engine, ideally cross-interface).
- INT-006: Desktop and Ratatui must consume shared application services; no
  interface-local business logic, no CLI subprocesses for desktop CRUD, no
  local HTTP server for ordinary operations.
- INT-007: Every privileged operation must enforce authorization inside Rust
  before decryption, reveal, injection, or spawn.
- INT-008: Never treat frontend validation as a security boundary; TypeScript
  convenience validation is UX only.
- INT-009: Test cross-interface workflows using real persisted data in
  isolated synthetic stores.
- INT-010: Verify native IPC independently of React (raw mock-runtime probes
  in `src/infrastructure/ipc/probe_tests.rs` and capability/manifest parity).
- INT-011: Successful compilation does not prove functional integration.
- INT-012: Synthetic data is permitted only within isolated testing and
  explicit development fixtures.
- INT-013: Every implemented feature must have documented interface parity in
  `docs/testing/interface-parity-matrix.md` and `docs/features/interface-parity.md`.
- INT-014: Never hide incomplete functionality behind a polished interface;
  unsupported operations return typed errors and honest unavailable states.
- INT-015: Never sacrifice security or correctness for UI convenience.

Every Tauri command must exist in all four registration layers: the Rust
`#[tauri::command]`, the `generate_handler!` registry in
`src/infrastructure/ipc/tauri.rs`, the `DESKTOP_COMMANDS` manifest in
`build.rs` (which generates `permissions/autogenerated/*.toml`), and the
`allow-*` entries in `desktop/capabilities/default.json`. A command missing
from any layer is denied by the production ACL even though it works in dev.

### Completion criteria additions

A task is not complete until the relevant feature specification, operation/interface contract, compatibility matrix, feature status, validation evidence, and unresolved-decision register are updated where applicable. Use `.factory/handoffs/task-handoff.md` for substantive handoffs.
