# Product roadmap

This roadmap is dependency ordered. It complements, but does not replace, the compatibility-oriented phase gates in `docs/migration/implementation-phases.md`.

## Phase 0 — Product and engineering foundation

Complete repository audit, product terminology, feature catalog/specs, architecture, contracts, security model, rules, skills, agent roles, pipelines, migration plan, and unresolved-decision register.

Acceptance: this documentation system exists and is internally traceable.

## Phase 1 — Rust foundation and interface spike

Establish composition, contracts, typed errors, command architecture, test harness, desktop/Tauri single-package spike, and CLI compatibility harness.

Acceptance: verification gates pass; ADR 0006 decided with spike evidence; no fake feature success.

## Phase 2 — Security infrastructure

Implement legacy-compatible cryptography, secret memory hygiene, protected filesystem operations, locking, canonical serialization, platform adapters, and fixtures.

Acceptance: known-answer vectors, tamper tests, protected-file tests, plaintext canaries.

## Phase 3 — Storage engine

Implement encrypted local storage, profile registry, revision anchors, MongoDB adapter, transactions, TLS policy, rollback/fork detection.

Acceptance: local integration plus real transaction-capable MongoDB evidence where claimed.

## Phase 4 — Credential and vault engine

Implement simplified credentials, compatibility projection, folders, templates, typed fields, notes, tags, metadata, snapshots/history, vault lifecycle.

Acceptance: legacy fixture round-trips and simplified model migration dry-run.

## Phase 5 — Keys, recovery, sessions

Implement owner/share keys, recovery kits, recovery use, session unlock, native keychain adapters.

Acceptance: platform keychain evidence and negative binding/rollback tests.

## Phase 6 — Authorization engine

Implement policies, grants, confirmation, required mode, activity recording, policy tooling, stable identity bindings.

Acceptance: authorization regression matrix including concurrency and deny precedence.

## Phase 7 — Execution and agent firewall

Implement shell-free execution, injection, output bounds/redaction, project configs, broker protocol, named agent permissions, session budgets.

Acceptance: real child-process and broker integration evidence on claimed platforms.

## Phase 8 — Data management

Implement import/export/backup/firewall restore/migration, conflict detection, overwrite semantics, archived-grant discard.

Acceptance: round-trip fixture evidence and rollback-aware recovery tests.

## Phase 9 — Interface completion

Complete simplified CLI adapters, Ratatui TUI, Tauri/React desktop using shared services incrementally.

Acceptance: interface parity matrix verified for shared outcomes and authorization decisions.

## Phase 10 — Production hardening

Complete independent security review, native packaging, update authenticity, performance benchmarking, cross-platform release matrix, migration documentation, and release approval.

Acceptance: release gates in `rules/11-release-rules.md` pass with evidence attached.
