# Kavrix production-readiness audit report

## Verdict

**NOT PRODUCTION READY — BLOCKED / FAIL.**

The local vault, credential, project-environment, managed-execution, usage-record, CLI, TUI-unit, desktop-IPC-probe, and analytics foundations are substantial and real. Native Windows managed execution now has black-box evidence for injection, isolation, redaction, usage persistence, Unicode/multiline/large values, exit codes, timeouts, batch-script refusal, and authorization-denial persistence. Node.js, Go, Rust, Bash, and PowerShell child-process injection has been exercised on Windows with synthetic credentials, and a controlled local service authenticated a secret-derived proof without printing the secret.

The requested production objective is nevertheless blocked by missing core product capabilities. Stored execution policies, grants, agent inventory/broker/session authorization, audit service surfaces, backup/restore workflows, authenticated agent attribution, and the mandatory external-AI-agent acceptance workflow are not implemented in the shared Rust engine. Their CLI surfaces fail closed with typed `UNIMPLEMENTED` errors or absent subcommands. That is safer than pretending support exists, but it means the product cannot satisfy the requested production-ready secrets-firewall workflow.

## What changed in this audit pass

1. **Denied managed executions are now persisted** when the request reaches validated project/environment selection and is then refused by credential confirmation/reveal authorization. The encrypted execution record is terminal `denied`, has no process start, zero authorized/delivered variables, no process ID, a denial classification, and a redacted timeline event. Recording is best-effort and never changes the authoritative error. Malformed requests, unsupported policy/grant/agent flags, missing projects, invalid environment selection, and working-directory/config validation failures still occur before a durable execution context and are not execution records.
2. **A native Windows black-box regression** was added in `tests/cli_blackbox.rs`. It uses the compiled CLI and real child processes rather than mocks.
3. **Runtime Activity and both desktop analytics dashboards now refresh visible data automatically** every 30 seconds while the window is visible, using the shared `useVisibleRefresh` hook. This is bounded polling, not an event stream; hidden windows do not poll.
4. **Documentation and UI caveats were corrected** so they no longer claim that all pre-run authorization denials are unpersisted. They now distinguish recorded post-selection denials from earlier validation failures.
5. **Feature-catalog and usage-observability evidence statements were updated** to reflect native Windows evidence and the remaining cross-platform gaps.
6. **CLI execution-detail output now exposes durable attribution metadata** (`environmentIds`, `environmentRevisions`, and structured `credentialReferences`) consistent with the desktop IPC projection; the previous CLI omission made cross-interface inspection incomplete.
7. **Execution lifecycle persistence was made concurrency-resilient.** Record creation/start/exit lifecycle pairs now commit in combined encrypted vault mutations, execution updates no longer use a stale read-modify-write revision across unrelated vault mutations, and observability writers retry cross-process lock/revision contention with bounded full-jitter backoff. Non-conflict failures still fail closed.
8. **The Windows black-box regression now executes three concurrent managed runs** and requires all eight records to reach terminal state with the expected lifecycle-event count.

## Executed runtime-injection evidence

Native Windows, synthetic canaries only:

| Scenario | Result | Evidence |
|---|---|---|
| PowerShell child with direct and credential-reference variables | PASS | compiled CLI black-box regression |
| Parent-process environment isolation | PASS | black-box parent-marker assertion |
| No plaintext `.env` materialization | PASS | black-box filesystem assertion |
| Exact secret redaction from captured stdout/stderr | PASS | black-box canary assertions |
| Unicode secret value | PASS | black-box regression |
| Multiline secret value | PASS | black-box regression |
| Large secret value | PASS | black-box regression |
| Non-zero exit propagation | PASS | black-box regression |
| Timeout classification/termination | PASS | black-box regression |
| `.cmd`/`.bat` direct target refusal | PASS | black-box regression |
| Dry run does not spawn or write usage | PASS | black-box regression |
| Post-selection confirmation denial persisted | PASS | black-box regression, including attempted credential-reference attribution with zero delivered variables |
| Usage export is sanitized and non-overwriting | PASS | black-box regression |
| Node.js child authentication workflow | PASS | real managed child printed `node-authenticated`; secret value not printed |
| Go child authentication workflow | PASS | real managed child printed `go-authenticated`; secret value not printed |
| Rust child authentication workflow | PASS | real managed child printed `rust-authenticated`; secret value not printed |
| Bash child authentication workflow | PASS | real managed child printed `bash-authenticated`; secret value not printed |
| Controlled local service authentication | PASS | managed Node client received HTTP 204 using a secret-derived proof and printed `controlled-service-authenticated` |
| Python child injection | BLOCKED | Python is broken/missing on this host (`WindowsApps` stub and configured Python 3.13 path both fail) |
| Linux/macOS execution in this pass | NOT TESTED | this host is Windows; historical macOS test evidence exists but was not independently rerun here |

Important boundary: an authorized child process receives plaintext environment values and can print, exfiltrate, or otherwise disclose them. Kavrix currently provides controlled delivery, minimal inherited environment, shell-free argv invocation, output redaction for exact injected values, timeout termination, and encrypted metadata. It is **not** a sandbox and does not make a secret unreadable to the receiving process.

## Verification results in this pass

| Gate | Result | Evidence / limitation |
|---|---|---|
| `cargo fmt --all -- --check` | PASS | completed in the full Rust gate chain |
| `cargo check --locked --all-targets` | PASS | completed |
| `cargo clippy --locked --all-targets -- -D warnings` | PASS | completed after refactoring the denial helper |
| `cargo test --locked` lib tests | PASS | 444 passed, 1 ignored in the final sweep |
| `cargo test --locked` CLI black-box tests | PASS | 18 passed in the full suite, including the concurrent native Windows managed-execution regression |
| `cargo test --locked` organization parity tests | PASS | 2 passed |
| Frontend TypeScript | PASS | `tsc -b` |
| Frontend lint | PASS WITH WARNINGS | exit zero; 581 non-failing shadcn/no-restyle and React warnings remain, so lint is not clean |
| Frontend full test suite | PASS | 64 files, 555 tests passed in a quiet rerun |
| Frontend production build | PASS | Vite/Rolldown build completed; large chunk warnings remain |
| Rust/Tauri release build | PASS | final custom-protocol release build and NSIS packaging completed in 10m37s |
| Windows installer/NSIS artifact | PASS FOR UNSIGNED LOCAL TEST SCOPE | final artifact hashes and install/CLI-in-use/retry/uninstall evidence are recorded in `docs/engineering/validation-evidence.md`; signed installer/update behavior remains untested |
| Python documentation/boundary scripts | PASS | module-boundary, documentation-consistency, and anti-slop scripts passed with the working Python 3.12 interpreter; Python child-process injection remains untested |
| `cargo audit` / `cargo deny` | PASS WITH WARNINGS | audit exits 0 with seven allowed transitive warnings after the serde security update; deny exits 0 for advisories/bans/licenses/sources with non-failing feature warnings |
| Production Tauri webview workflows | PARTIALLY VERIFIED | real production WebView2 unlock and Settings → About smoke passed on Windows; complete business workflows remain untested |
| Linux/macOS runtime evidence | NOT TESTED IN THIS PASS | compilation or historical evidence is not equivalent to current runtime verification |

## Feature verification matrix

| Capability | Classification | Notes |
|---|---|---|
| Vault initialization/unlock/local encrypted storage | PASS | black-box initialization, lifecycle, concurrency, canary-scan, and IPC evidence exists |
| Credential CRUD/fields/history | PASS FOR CORE WORKFLOWS | extensive CLI black-box and engine tests; no production-webview workflow evidence for current build |
| Project/environment CRUD and variable metadata | PASS FOR CORE WORKFLOWS | CLI lifecycle and canary tests pass |
| Runtime environment injection | PARTIALLY VERIFIED | strong Windows evidence across multiple runtimes; Python blocked; Linux/macOS not tested in this pass |
| Environment isolation/redaction/no `.env` sidecar | PASS ON WINDOWS | exact injected canaries redacted; receiving plaintext processes can still disclose them |
| Usage/execution persistence | PASS FOR MANAGED LOCAL EXECUTION | completed/failed/denied/timed-out records persist across separate CLI invocations; concurrent managed-run regression passes |
| Usage event semantic accuracy | PARTIALLY VERIFIED | injection is tracked honestly, but no broker proves actual secret consumption; summary dimension semantics need clarification |
| CLI usage inspection | PASS | real usage output was read back through the compiled CLI |
| Desktop usage/dashboard display | PARTIALLY VERIFIED | typed IPC probes and frontend tests pass; production-webview evidence absent |
| Dashboard automatic refresh | PARTIALLY VERIFIED | visible-window polling implemented and unit-tested; not event-driven |
| TUI | PARTIALLY VERIFIED | Ratatui state/unit coverage exists; no interactive end-to-end terminal workflow was executed |
| Stored execution policies | BLOCKED | `policy list` returns typed `UNIMPLEMENTED` |
| Grants/revocation | BLOCKED | `grant list` returns typed `UNIMPLEMENTED`; mandatory revocation workflow impossible |
| Agent inventory/session/broker authorization | BLOCKED | no `agent list`; brokered permission model absent |
| Audit logs | BLOCKED | audit service surface returns typed `UNIMPLEMENTED` |
| Backup/restoration | NOT TESTED / INCOMPLETE EVIDENCE | no complete user-facing backup-restore verification in this pass |
| External AI coding-agent acceptance workflow | BLOCKED | depends on missing policy/grant/agent authorization capabilities |
| MongoDB zero-knowledge storage | PARTIALLY VERIFIED | integration-shaped tests exist, but no live MongoDB service test was run |
| Cross-platform support | NOT VERIFIED | current pass is Windows-only |

## Security findings

**Blocker:** execution policy, grant, brokered agent, and audit authorization planes are absent. The mandatory acceptance scenario cannot be completed. Fail-closed typed errors are correct interim behavior, not production readiness.

**High:** managed execution is not a sandbox. Authorized children receive plaintext environment variables and can disclose them. There is no live production-webview evidence for the current build. Crash reconciliation and Windows process-tree cleanup/Job Object evidence are incomplete.

**Medium:** dashboard synchronization is polling rather than event-driven. Usage-summary dimension semantics remain ambiguous: execution records distinguish attempted credential references from zero delivered variables on denial, but some analytics projections still use broad reference/injection wording that must not be interpreted as proof of use. Arguments are user-controlled metadata; exact resolved secret values are rejected for successful plans, but the engine cannot prove arbitrary user arguments are non-secret when resolution stops early.

**Environmental:** Python child-process injection, live MongoDB validation, Linux/macOS execution, signed updater installation, and full production-webview business workflows remain untested. Frontend lint exits zero but has 581 design-system/React warnings. Supply-chain gates now run, but seven allowed transitive audit warnings remain (`chrono`, `paste`, zbus-family maintenance advisories, and `lru` unsoundness advisories through Ratatui).

## Mandatory acceptance-scenario status

| Step | Status |
|---|---|
| Open Kavrix desktop | PARTIALLY VERIFIED — startup/preview evidence only, not a current production-webview workflow |
| Create vault/project/environment/credentials | PASS through real CLI/manual workflows |
| Configure execution policy | BLOCKED — policy service absent |
| Start external AI coding agent | BLOCKED — broker/session/grant model absent |
| Agent executes authorized command | BLOCKED |
| Controlled service authentication | PASS for a direct managed Node child, not for an external AI agent |
| Injection/execution recorded | PASS |
| Desktop dashboard updates | PARTIALLY VERIFIED — polling implemented; production webview not proven |
| Project/credential detailed usage inspection | PARTIALLY VERIFIED — durable project/environment/credential references are exposed through CLI and desktop IPC, but analytics wording does not yet cleanly separate attempted references from delivered injections everywhere |
| CLI retrieves same history | PASS |
| Revoke authorization | BLOCKED — grant/policy revocation absent |
| Repeat execution denied | PARTIALLY VERIFIED for reveal/confirmation denial, not policy/grant revocation |
| Denial appears in records | PASS for post-selection confirmation/reveal denials |
| Restart/persistence | PASS across separate CLI process invocations using the same vault |
| Secret leakage scan | PASS for synthetic canaries in the Windows test tree, within scan limits |
| Repeat from desktop/CLI/TUI | NOT TESTED as a complete cross-interface workflow |

## Required work before any production-ready claim

1. Implement shared-engine policy, grant, approval, session, agent identity/broker, and audit services.
2. Implement and test authorization revocation and expiry, then execute the mandatory external-agent workflow.
3. Produce production-webview evidence on the current Tauri build.
4. Extend the fresh unsigned Windows NSIS evidence with interactive-copy review, upgrade/downgrade replacement, per-machine installation, cancellation/partial-write recovery, reboot interaction, and signed-installer validation. Basic custom-directory install, CLI-in-use refusal/retry, shortcut, payload, CLI onboarding, production-webview smoke, and removal evidence now exists.
5. Run Python child-process injection with the working Python interpreter; repository Python gates themselves now pass.
6. Run current Linux and macOS runtime matrices.
7. Extend ADR 0010 evidence beyond this Windows artifact. The synchronized `kavrix`/`kavrix-desktop` split, installer inclusion, shortcut targeting, non-interactive CLI onboarding, in-use protection, and uninstall behavior are now evidenced on Windows; Linux/macOS artifacts, signed updater behavior, upgrade replacement, and distribution-channel coexistence remain unverified.
8. Define usage-summary dimension semantics and make every analytics/UI label distinguish attempted references, delivered injections, and observed use.
9. Implement crash reconciliation and platform-specific process-tree cleanup evidence.
10. Validate signed end-to-end updates, invalid signatures, interrupted downloads, migration failure recovery, and an actual tag run of the release workflow; controlled supply-chain gates and the quiet full frontend suite now pass with documented warnings.

## Bottom line

Kavrix has a credible managed local execution foundation, but it is not yet the production-ready AI-agent secrets firewall described in the acceptance objective. Local project-environment execution is partially verified on Windows; policy/grant/agent broker workflows are absent and must not be represented as working.
