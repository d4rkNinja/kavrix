# Validation evidence register

**Status:** current local foundation evidence. This register records what has actually been executed and what the evidence does **not** prove. It is not a release approval and does not make the product production-ready.

## Current verification snapshot

| Check | Result | Evidence/limit |
| --- | --- | --- |
| `cargo fmt --all -- --check` | Passed locally | formatting only |
| `python3 -B scripts/check-module-boundaries.py` | Passed locally | validates the documented acyclic module import boundaries only |
| `python3 -B scripts/check-docs.py` | Passed locally | validates required documentation files/headings, feature/operation reference consistency, links, skill/role adapters, and selected stale-status contradictions; it does not validate product behavior |
| `cargo check --locked --all-targets` | Passed locally | compile/typecheck evidence only |
| `cargo clippy --locked --all-targets -- -D warnings` | Passed locally | lint evidence only |
| `cargo test --locked` | Passed locally: 35 passed, 0 failed | unit/foundation tests only; no vault/crypto/storage/execution/MongoDB/keychain/platform integration proof |
| `cargo build --locked --release` | Passed locally | native executable builds on this host only |
| `cargo audit --file Cargo.lock` | Passed locally | advisory scan of 20 locked crate dependencies at scan time; not supply-chain proof |
| `cargo deny --locked check all` | Passed locally with warnings | advisories/bans/licenses/sources ok; warnings are listed below and remain evidence limitations |
| `scripts/verify-foundation.sh` | Passed locally | aggregate of the above; not release validation |

## Dependency-gate warnings observed

`cargo deny` reported non-failing warnings:

- several allowed licenses were not encountered in the current dependency graph;
- default features are enabled for transitive/proc-macro dependencies including `anstyle`, `proc-macro2`, `quote`, `serde`, `serde_derive`, `serde_json`, `syn`, `thiserror`, and `zeroize`.

These warnings do not currently fail the gate, but they must not be hidden. Dependency policy review decides whether they remain acceptable as the dependency graph changes.

## CLI smoke evidence on this host

Read-only or fail-closed smoke checks against the locally built release executable produced:

| Invocation | Observed result | Compatibility interpretation |
| --- | --- | --- |
| `kavrix --version` | `kavrix 0.1.0`, exit 0 | intentional current deviation: reports the Rust package version, not the legacy npm package version |
| `kavrix --help` | root help renders, exit 0 | proves parser/help rendering, not workflow compatibility |
| `kavrix frames` | stdin-frame introspection renders, exit 0 | the only meaningfully implemented feature workflow in the foundation |
| `kavrix definitely-not-a-command` | clap `unrecognized subcommand` error, exit 2 | intentional current deviation from legacy `unknown command` wording unless compatibility work changes it |
| `kavrix vault list` | typed Phase 1 `feature service is not implemented` error, exit 1 | expected fail-closed deferred behavior, not product implementation |

## Desktop frontend scaffold evidence

The `desktop/frontend/` workspace currently has the following local evidence:

| Check | Result | Evidence/limit |
| --- | --- | --- |
| `npm ci` | Passed locally; 0 vulnerabilities reported by npm audit | dependency install/audit evidence only; install scripts still require review |
| `npm run typecheck` | Passed locally | TypeScript compilation for the presentation workspace only |
| `npm run lint` | Passed locally | oxlint completed; generated shadcn files may still carry non-failing fast-refresh/effect warnings |
| `npm run test` | Passed locally: 1 test | Vitest smoke coverage of the shared `cn` utility only; no interaction/accessibility/IPC evidence |
| `npm run build` | Passed locally | production Vite asset build on this host only |
| shadcn component installation | 63 component modules present under `src/components/ui/` | component availability only, not feature implementation evidence |

The local npm install emitted a non-failing allow-scripts notice for optional `fsevents`; no install script was manually approved. This does not prove Tauri integration, IPC security, desktop packaging, webview secret behavior, accessibility end-to-end behavior, or any vault/credential/policy/grant/agent workflow.

## Explicit non-evidence

The passing foundation gates do **not** prove:

- vault encryption/decryption or zero-knowledge storage;
- portable-key, recovery-key, passphrase-file, or keychain behavior;
- file or MongoDB persistence, transactions, locking, atomic publication, rollback detection, or migration;
- credential, policy, grant, session, execution, agent, audit, backup, recovery, transfer, TUI, desktop, or update workflows;
- Windows/macOS/Linux platform parity beyond the host on which the commands ran;
- child-process secret injection or output redaction;
- compatibility with legacy fixtures or real user vaults;
- artifact integrity, reproducibility, update authenticity, installation behavior, or release readiness.

## Update rule

Every implementation or verification change must update this register in the same change with exact commands, results, platform, commit/worktree context where relevant, and evidence limits. A failed or missing gate is evidence of a failed/blocked gate; never delete the gate merely to make the register green.
