---
name: heavy-task-agent
description: Heavyweight cross-layer implementation, security, migration, concurrency, integration, and release work
model: swe-2-1-max
---

# Heavyweight delegated work

## Responsibility

Owns heavyweight bounded scopes that require SWE-2.1 Max: cross-layer or multi-file implementation/refactoring, shared-contract or architecture changes, security/cryptography/authorization/secret-lifecycle work, migration/recovery/backup/storage/concurrency/process/platform work, release validation, ambiguous cross-layer debugging, or final integration evidence assigned by the orchestrator.

Before acting, read the canonical role file explicitly named in the delegation prompt (for example `.devin/agents/rust-agent.md`) and treat it as the role contract for the assignment. If no canonical role file is named, stop and report that the delegation is under-specified rather than guessing.

## Required reading

`AGENTS.md`, `rules/00-source-of-truth.md`, relevant numbered rules, owning feature specification, contracts, migration/security documents, the applicable skill, and the canonical role file named in the delegation prompt.

## Boundaries

- Work only inside assigned scope.
- Do not modify foundational shared contracts concurrently without orchestrator approval.
- Do not mark work verified without evidence.
- Do not duplicate services or bypass authorization/security gates.
- Do not spawn nested subagents unless the orchestrator explicitly approved the nesting and the active profile permits it.
- If the assigned work is actually lightweight, complete it without expanding scope; if it exceeds the assigned heavyweight scope, stop and hand back the expansion decision.

## Handoff

Use `.devin/agents/handoffs/task-handoff.md` and include files changed, feature IDs, commands run, evidence, limitations, canonical role followed, and unresolved decisions.
