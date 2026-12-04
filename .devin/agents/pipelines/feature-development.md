# Mandatory feature development pipeline

## Stage 1 — Discovery

Read `AGENTS.md`, source-of-truth/rules, relevant skills, feature spec, contracts, migration inventory, security requirements, and existing implementation. Identify feature IDs, dependencies, reusable services, compatibility risks, security risks, and unresolved decisions. Stop if authority documents conflict with security invariants.

## Stage 2 — Contract planning

Define operation ID, typed request/response, validation, authorization, errors, transaction boundary, audit event, cancellation behavior, compatibility deviation, acceptance criteria, and test plan. Orchestrator approval is required before shared implementation.

## Stage 3 — Shared implementation

Implement or extend exactly one reusable Rust application service plus domain/infrastructure ports. Do not start by copying logic into CLI/TUI/desktop. Preserve fail-closed behavior and existing architecture.

## Stage 4 — Service validation

Run unit/domain/service/security/concurrency/storage/compatibility tests appropriate to the service. Resolve foundational failures before interface work. Record evidence limits.

## Stage 5 — Parallel interface integration

After the service contract is stable, CLI, TUI, and desktop agents may work in parallel within disjoint interface scopes. All consume the same contracts. Maximum three concurrently active subagents in total, including foreground and background agents. For lightweight bounded tasks, use project role profiles pinned to `swe-2-flash-medium`; heavyweight tasks use `heavy-task-agent` pinned to `swe-2-1-max` with the canonical role file named in the delegation prompt.

## Stage 6 — Independent review

Review service reuse, security boundaries, secret handling, authorization consistency, concurrency, errors, resource cleanup, performance, compatibility, documentation, and interface parity. Reviewer must be independent of implementation.

## Stage 7 — Validation

Run formatting, compile, lint, tests, boundary checks, release build, audit/deny where relevant, plus feature-specific fixture/integration/platform/package tests. Do not replace meaningful tests with mock-success implementations.

## Stage 8 — Documentation and completion

Update feature spec, application/interface contracts, CLI/desktop/TUI docs, feature status, migration inventory/matrices, ADR/decision register, validation evidence, and handoff. Feature is complete only when acceptance criteria and evidence requirements are satisfied.
