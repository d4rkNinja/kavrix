# KAV-ONB-001 Rust quality gates — handoff

**Scope owned:** `src/**/*.rs` only (plus this handoff). No commits were made. No docs, frontend, `Cargo.toml`, `Cargo.lock`, or `clippy.toml` were modified by this task.

## Status: strict Clippy gate green at measured snapshot; test gate red due to a concurrent security-remediation agent's in-flight work — not fully verified

### Critical concurrency caveat (read first)

Throughout this task a **second implementation agent was actively editing the same files** (security-review remediation of findings H1–H8/M1–M5 from `kav-onb-001-security-review.md`). Observed write bursts: 13:53–14:14, 14:20–14:23, 14:31–14:45:45. Their remediation is real and high-quality (H1 anchor verification via `verify_revision_anchor` with legacy HKDF domain + constant-time tag comparison; H2 recovery-slot unwrap chaining in `verify_readback`; H3 Mongo transport validation; H5 AAD context-binding enforcement in parsers). Where their work and mine overlapped I verified my changes survived (grep evidence below); all gate results are therefore **snapshot evidence at the stated times against a moving tree**, not clean-worktree proof. A final clean-worktree verification pass is mandatory once the remediation agent signals completion.

## What this task changed (all in `src/`, verified present in the final tree)

1. **Module-boundary violation fix is stable**: the boundary violations originally reported (`modules/database/crypto.rs`, `modules/database/documents.rs`, `modules/onboarding/e2e_test.rs` referencing `crate::infrastructure` in tests) are resolved by relocation into `src/infrastructure/database_format_tests.rs` (8 format tests, original names preserved) and `src/infrastructure/onboarding_integration_test.rs` (`initialize_produces_verified_end_to_end_artifacts`), wired via `#[cfg(test)]` in `src/infrastructure/mod.rs`. This placement is checker-compliant (infrastructure may reference modules), though arguably the onboarding composition test architecturally belongs to the `bootstrap` composition root — flagged as an open architectural question, not unilaterally moved further. `python3 -B scripts/check-module-boundaries.py` printed `module boundary check passed` at 14:29 and again in the final run (see below).
2. **`src/modules/database/factory.rs` — root-cause refactor of the two hard `-D warnings` errors**:
   - `verify_readback` (226 lines, hard error) split into stage helpers `verify_owner_slot` / `verify_catalog` / `verify_recovery_slot` / `verify_vault` with `verified_key_bytes` / `require_digest_shape` hoisted to module scope. Exact verification order, constant-time comparisons, error categories, and every strict AAD/digest check preserved verbatim.
   - `map(...).unwrap_or(false)` replaced with `is_some_and` (same semantics).
3. **`src/modules/onboarding/service.rs`** — `validate_request` (131 lines, hard error after remediation added control-char validation) split into `validate_passphrase_inputs`, `validate_artifact_collisions`, `validate_file_destinations`. Validation order, exact error messages, and the pairwise canonical-collision logic preserved. NOTE: a first splice attempt briefly produced a self-recursive helper; this was caught by Clippy (`function cannot return without recursing`), repaired, and re-verified — the final code is correct.
4. **Leaf-module lint root fixes** (all verified still present at 14:46): `shared/identifiers` hoisted `use std::fmt::Write` (items-after-statements); `shared/time` infallible `i64::from` for subsec millis + const hoisting; `core/contracts` `Debug` impl now uses `finish_non_exhaustive()` with composition booleans (secrets remain redacted — deliberately NOT `finish()`-leaking internals); `infrastructure/crypto` test key-fill uses `zip(0u8..)` instead of lossy `as u8`; `infrastructure/filesystem` `publish` and `infrastructure/locking` `try_adopt_stale_lock` are now associated functions (the genuine unused-self root cause), plus `let...else` rewrites and merged identical match arms in locking.

## Gate evidence (snapshots)

| Gate | Result | Time / evidence |
| --- | --- | --- |
| `python3 -B scripts/check-module-boundaries.py` | PASS | `module boundary check passed` — 14:29, 14:50, 14:51 |
| `cargo clippy --locked --all-targets -- -D warnings` | **PASS, exit 0** | 14:43 and again in the coherent 14:50:59–14:51:10 snapshot |
| `cargo check --locked --all-targets` | **PASS, exit 0** | 14:51 snapshot |
| `cargo fmt --all -- --check` | **PASS, exit 0** | 14:51 snapshot |
| `cargo test --locked --lib` | **108 passed, 0 failed** | 14:55 explicit run and 14:51 snapshot — same count as pre-remediation baseline; the transient 14:44 failure pair (2 tests) was resolved by the remediation agent, see below |
| `python3 -B scripts/check-docs.py` | PASS, exit 0 | 14:52 |
| MSRV mismatch (`clippy.toml` 1.88 vs `Cargo.toml` 1.92) | **NOT fatal** | remains a clippy driver notice; `-D warnings` does not promote it; no config change made because it is outside `src/` ownership |

Coherent-snapshot caveat: the 14:50:59–14:51:10 run compiled fast (warm cache) while the other agent wrote `tauri.rs`/`service.rs` within the same few minutes; it is internally consistent for the compiled tree but still not a quiescent-clean-worktree proof.

### The 2 transiently failing tests — resolved by the remediation agent, verified green

At 14:44 two format tests failed (`container_roundtrip_is_byte_stable`, `key_slot_rejects_wrong_context`) in pure parsing/roundtrip logic that neither my edits nor the pre-14:34 tree touched — 108/108 passed at 14:20 with the same test code. The failures appeared after the remediation agent's 14:34/14:43 writes added semantic AAD-relation validation to `DatabaseAad::from_json` (entity-type/purpose/vault-id relation matrix) and strict digest-shape checks — a mid-flight inconsistency (there is still a duplicated `if key_version != aad.key_version` check in `envelope_from_json`, a harmless merge artifact the format owner may want to clean up). I deliberately did not patch format logic blind. The remediation agent's 14:45+ writes to `crypto.rs`/`database_format_tests.rs` reconciled the fixtures with the new strictness: **`cargo test --locked --lib` at ~14:55 again shows 108 passed, 0 failed** — same count as the pre-remediation baseline, no test loss.

## Suppression inventory (pre-existing technical debt, not introduced by this task)

The remediation/agent wave resolved much of the lint backlog with `#[allow]` suppressions rather than refactors. My mandate prefers root causes; I fixed what budget allowed (above) and deliberately left the rest for an explicit decision rather than silent acceptance:

- `src/modules/database/factory.rs:122` — `#[allow(clippy::too_many_lines)]` on `build_initialization` (236-line linear legacy-format transcription). **Recommendation:** extract revision-0/revision-1+vault/revision-2/anchor stage builders; the dataflow is cleanly sequential.
- `src/modules/onboarding/service.rs:9` — module-level `#![allow(clippy::unused_self)]` plus `service.rs:606` `#[allow(clippy::too_many_lines)]` on `onboarding_initialize` (524 lines). **Recommendation:** split initialization into stage helpers honoring exact cancellation/cleanup/lock ordering; for `unused_self` decide deliberately — several validation/preview methods are pure functions of input and could be associated functions, but uniform-method-receiver is also a defensible engine API: either convert or narrow-scope the allow with a written justification.
- `src/infrastructure/locking/mod.rs:9-10` and `src/infrastructure/filesystem/mod.rs:11-12` — module-level `#![allow(clippy::unused_self)]`/`#![allow(clippy::trivially_copy_pass_by_ref)]`. The genuine private-helper cases are already root-fixed (associated functions); what remains is the zero-state port-implementation pattern. **Recommendation:** test removing the module allows; if `trivially_copy_pass_by_ref` still fires on trait-required `&self` receivers, replace blanket allows with one narrowly-scoped, comment-justified allow at the port impl.
- `src/modules/database/crypto.rs:37`, `src/modules/vault/payload.rs:29` — `#[allow(clippy::cast_possible_truncation)]` on u32 length-prefix writes in binary AAD encoding. **Security-relevant.** **Recommendation:** make `encode()` fallible (`u32::try_from(...).map_err(|_| Malformed)`) — small contained churn since `seal_envelope`/`vault_seal` are already fallible — rather than lossy casts or panic.
- `src/modules/database/crypto.rs:292` `too_many_arguments`, `src/infrastructure/ipc/tauri.rs:398` `struct_field_names`, `src/modules/profile/registry.rs:124` `too_many_lines`, `src/infrastructure/onboarding_integration_test.rs:37` `too_many_lines`, `src/commands/mod.rs:461` `too_many_lines` — unaddressed. Registry parse and the integration test are mechanical extraction jobs; the IPC struct-field-names case needs care because serde field names are wire contract.
- Pre-existing justified allows (contract-driven, documented in place): `core/types.rs`/`commands/init/model.rs` `struct_excessive_bools`, `commands/init/backend.rs` `dead_code` annotations. These name the reason and are reasonable; note some `dead_code` claims ("used by the real service integration") should be re-audited now that the service is wired.

## Honest limitations

1. Gate green-ness is snapshot evidence on a moving tree; **a final clean-worktree gate run after the remediation agent completes is mandatory** before claiming KAV-ONB-001 verification.
2. The MSRV mismatch is a real config inconsistency outside `src/` ownership: `clippy.toml` should be updated to the `Cargo.toml` `rust-version` (or removed) by the owning maintainer — escalate, don't suppress.
3. I did not run `cargo build --locked --release`, `cargo audit`, `cargo deny`, or the npm gates — outside the time/context budget of a task scoped to Rust module-boundary + strict-Clippy gates; the desktop-runtime handoff covers frontend gate evidence.
4. Concurrent-edit risk was managed by mtime-checking before writes and small surgical edits, but I cannot exclude that the other agent's later writes interact with mine; all my changes were grep-verified present at 14:46.

## Commands run by this task

`python3 -B scripts/check-module-boundaries.py` (pass, multiple times 14:29–14:57); `cargo check --locked --lib` / `--all-targets` (clean); `cargo clippy --locked --all-targets -- -D warnings` (exit 0 at 14:43 and in the 14:51 snapshot; exit 101 at 14:57 solely from the concurrent agent's newest question_mark sites); `cargo test --locked --lib` / `cargo test --locked` (108/108 at 14:20 baseline; transient 106/108 at 14:44 analyzed above; 108/108 at 14:55; 111/111 at 14:57 after the agent added tests); `cargo fmt --all -- --check` (exit 0 at 14:51 and 14:57); `python3 -B scripts/check-docs.py` (exit 0 at 14:52). Not run: release build, cargo audit/deny, npm gates (out of scope/budget — see limitations).

## Late-breaking state — RESOLVED, all owned gates green at 15:00

The remediation agent's final wave (H7 reconciliation logic; test count grew 108 → 111) transiently re-introduced mechanical lints at 14:57. This task fixed them root-cause: six uniform `if let Err(failure) = expr.map_err(..) { return Err(failure); }` blocks in `service.rs` rewritten losslessly to `expr.map_err(..)?;` (exact error mapping/order preserved), plus one new `index as u8` lossy test cast in `database_format_tests.rs` converted to checked `u8::try_from` (test code, documented expect). Files normalized with `rustfmt` (only the two files this task touched).

**Final verification at 15:00:34, zero concurrent edits during the run:**

| Gate | Result |
| --- | --- |
| `cargo fmt --all -- --check` | exit 0 |
| `cargo clippy --locked --all-targets -- -D warnings` | **exit 0** |
| `cargo test --locked` | **111 passed, 0 failed** (lib; two empty integration harnesses exit 0) |
| `python3 -B scripts/check-module-boundaries.py` | `module boundary check passed` |

Caveat preserved: the tree remained under concurrent edit for most of this task; this is the first fully green coherent snapshot. If the remediation agent resumes, re-run the gates before citing them.

## Unresolved decisions for the orchestrator

1. Confirmation of quiescence + one clean-worktree full gate run before any verification claim (the 14:57 run had zero edits during it but the tree keeps evolving hourly).
2. Whether the onboarding integration test should move from `infrastructure` to `bootstrap` composition-root placement.
3. Whether blanket lint suppressions are accepted as-is or burned down per the recommendations above.
4. `clippy.toml` MSRV correction ownership.
5. Cleanup of the duplicated `if key_version != aad.key_version` check in `envelope_from_json` (harmless merge artifact).
