# Task handoff: CLI adapter, environment detection, destructive-confirmation, frames, and TUI remediation

## Canonical role

`heavy-task-agent` (SWE-2.1 Max), heavyweight delegated scope over
`src/cli/**`, `src/commands/**`, `src/presentation/tui/**`, `tests/cli_blackbox.rs`,
plus the approved narrow `src/bootstrap.rs` environment wiring. No forbidden
paths were modified (`modules/credential`, `modules/database`, `infrastructure`,
`desktop/frontend`, `docs` all untouched).

## Files changed

- `src/bootstrap.rs` — real `RuntimeEnvironment` detection (`IsTerminal` for
  stdin/stdout/stderr; color permitted only on terminal stdout, disabled by
  presence of `NO_COLOR` or `TERM=dumb` via `ColorPolicy::detect`), wired once
  into the composition root.
- `src/cli/mod.rs` — bare interactive `kavrix` now routes into the same `tui`
  command path instead of failing with `unimplemented`; non-interactive bare
  invocation still renders root help with exit 0. TTY detection now uses the
  wired `RuntimeEnvironment` snapshot.
- `src/commands/support/credential.rs` — fixed clap downcast panic in
  `unlock()`: `--data-file`/`--key-file`/`--database`/`--collection` are value
  options and must not be probed with the boolean accessor (previously panicked
  with exit 101 on every credential-engine command because `key-file` has a
  declared default value); `--session` remains flag-probed.
- `src/commands/support/credential_ops.rs` —
  - `run_field_update`: removed dead panicking `explicit(matches, "values-stdin")`
    branch (the `--values-stdin` panic reproduction); mutually exclusive
    rejection for `--clear`/`--value-stdin`/`--value-stdin-base64`/`--values-stdin`.
  - `run_create`: mutually exclusive rejection for the four secret-input frame
    channels before any frame is consumed.
  - `run_edit`: `--description`/`--clear-description` and
    `--expires-at`/`--clear-expires-at` conflict rejection.
  - `run_create`: fixed second clap panic — unguarded `get_many("tag")` panicked
    for commands not declaring `--tag` (e.g. `item create`); now `has_arg`-guarded.
  - `run_remove`/`run_field_remove`: interactive prompts now sanitize the
    interpolated credential/field names with `sanitize_control_text`.
  - `run_field_get --copy`: sensitive or `CopyPolicy::Confirm` fields now
    require explicit confirmation distinct from `--copy` itself — `--yes`/`--confirm`
    non-interactively, interactive y/N prompt on a terminal, `ConfirmationRequired`
    (exit 17) otherwise. The service-side policy re-enforcement is unchanged.
- `src/commands/credential/list/command.rs` — `--template` filter actually
  forwarded into `run_list` (was hardcoded `None`).
- `src/commands/credential/create/args.rs` — `--tag` is now `repeated_value`.
- `src/commands/credential/edit/args.rs`, `src/commands/edit/args.rs` —
  `--clear-description` flag declared (the handler logic already existed but
  was unreachable).
- `src/commands/credential/show/args.rs` + `command.rs` — positional `<name>`
  now optional; adapter validates name-or-`--id` presence with a usage error.
- `src/commands/field/remove/args.rs`, `src/commands/item/remove/args.rs` —
  `--yes`/`--confirm` flags added so non-interactive destructive use is
  possible; the pre-existing confirmation gate in the shared handlers is
  unchanged (exit 17 without confirmation).
- `src/commands/credential/field/get/args.rs` — `--yes`/`--confirm` flags for
  clipboard-copy confirmation.
- `src/commands/frames/output.rs` — implemented credential-engine routes now
  document the real frame order: passphrase first, optional MongoDB URI second
  (with `--database-url-stdin`), then command frames; added entries for all
  implemented `credential`, `credential field`, `template`, `vault`, `item`,
  and `field` routes. `init` correctly keeps its documented MongoDB-first
  exception. Legacy-only unimplemented routes were left unchanged.
- `src/presentation/tui/state.rs` — `TextDialog`/`ConfirmDialog` carry a
  `return_mode` so dialogs restore the originating interaction mode.
- `src/presentation/tui/app.rs` —
  - dialogs capture/restore the originating mode (Esc/submit/confirm-complete
    no longer strand the operator in the wrong screen);
  - control/alt/super-modified key events are no longer inserted as literal
    text in dialogs, the create form, or search (`plain_text_modifiers`);
  - reveal-view copy of sensitive/confirm-policy fields now goes through the
    same explicit confirmation dialog as details-mode copy;
  - clippy hygiene: match guard, `clone_into`, documented `#[allow]` for the
    deliberate by-value `Zeroizing` ownership transfer in `submit_text`.
- `tests/cli_blackbox.rs` — 4 new regression tests (see evidence).

## Feature IDs

Credential/secret-management interface remediation within the Phase 1
foundation; no new feature-catalog behavior was added — this is defect repair
of existing CLI/TUI adapter surfaces.

## Commands run (evidence)

- `cargo fmt --all -- --check` — PASS.
- `cargo check --locked --all-targets` — PASS (no warnings).
- `python3 -B scripts/check-module-boundaries.py` — PASS.
- `python3 -B scripts/check-docs.py` — PASS.
- `cargo test --locked` — PASS: 226/226 lib tests (1 pre-existing ignore),
  13/13 blackbox tests including the new regressions:
  - `credential_adapters_map_inputs_without_clap_panics` — legacy `add`/`ls`
    no longer panic (the `key-file` downcast), `--values-stdin` field edit
    succeeds (the reported panic), mixed input flags exit 2, secret canaries
    absent from output.
  - `credential_adapter_flags_are_wired_to_the_service` — repeatable `--tag`,
    `show --id` without positional, `--template` filter yielding empty page
    for non-matching template, `--clear-description` success, set+clear
    conflict exit 2.
  - `destructive_commands_enforce_explicit_confirmation` — `item remove`/
    `field remove` exit 17 without flags, accept `--yes` (no clap rejection),
    `credential remove --yes` full success path.
  - `frames_output_documents_passphrase_first_for_engine_routes` — ordering
    regression guard.
- `cargo clippy --locked --all-targets -- -D warnings` — all in-scope code is
  clean; two failures remain in **pre-existing parent-owned files outside the
  delegation scope**: `src/modules/credential/legacy.rs:1316` (103/100 lines)
  and `src/modules/credential/service.rs:897` (105/100 lines) —
  `clippy::too-many-lines`. I did not touch those files; the credential-module
  owner must split or explicitly allow them for the clippy gate to go green.
- Manual black-box verification against a synthetic vault additionally
  confirmed: copy of a sensitive field exits 17 non-interactively without
  `--yes` and succeeds with `--yes` (clipboard copy confirmed in a macOS GUI
  session).

## Limitations and unresolved decisions (hand back to orchestrator)

1. **Bare interactive onboarding gap**: legacy bare `kavrix` probed the profile
   registry and routed never-onboarded machines into the init wizard. The Rust
   adapters have no profile-registry service boundary exposed for that probe,
   and no interactive onboarding wizard exists in the Rust TUI, so bare
   interactive invocation enters the TUI unlock flow, which fails closed with
   an honest unlock error on a fresh machine. Implementing the full legacy
   routing requires an onboarding/profile-registry service surface —
   shared-service work outside this scope.
2. **Structured context/service/item references do not resolve**: credentials
   created via `item create` cannot be found through
   `CredentialReference::Structured` (the simplified engine stores no
   context/service structure), so legacy `item remove`/`field remove` --yes
   paths reach resolution and fail `CREDENTIAL_MISSING` (11). The confirmation
   gate behavior is fully correct and tested; resolution semantics are a
   shared-service question already flagged as deferred in the compatibility
   documentation. No adapter defect remains here.
3. **CLI clipboard auto-clear**: `credential field get --copy` passes
   `auto_clear_seconds: None` because the CLI process exits immediately after
   copying and a detached clear thread would die with it — scheduling one
   would be fake security behavior. A durable clipboard-timeout story needs a
   service-level or platform-level design decision.
4. **TUI interaction test depth**: confirmation-flow logic is verified through
   state/render-level tests (return-mode capture, sanitization of destructive
   dialog content, modifier rejection, two-step duplicate authorization
   structure) plus the black-box CLI evidence. Full key-sequence interaction
   tests need `CredentialService` test doubles implementing the crypto/fs/store
   ports inside the presentation boundary — shared test infrastructure the
   module owners should provide.
5. **Command palette** (key `:`) remains unimplemented in the TUI; help text
   no longer overstates interaction beyond the actual keymap except for this
   known gap. Out of scope as a full feature.
6. Pre-existing clippy failures in `modules/credential` (above) block the
   whole-repo clippy gate until the credential-module owner resolves them.
7. `cargo build --locked --release` was not run (not part of the delegation
   minimum; debug build is green). No commit/push performed, per instructions.
