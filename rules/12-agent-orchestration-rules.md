# Rule 12 — Agent orchestration rules

## Delegation posture

Use subagents deliberately, not as default fan-out. Prefer direct execution when delegation coordination costs more than performing the work in the parent session. Parallel write scopes must be disjoint, and no two agents may modify foundational shared contracts concurrently without orchestrator coordination.

## Concurrency limit

At most three subagents may be concurrently active in total, including foreground and background agents. If three are active, wait for one to finish or perform the next item directly. Nested fan-out is not allowed unless an explicitly approved profile permits it.

## Model routing

Classify delegated work before spawning. The exact model identifiers are pinned in project subagent profiles so routing does not depend on ambiguous family aliases or the parent session model.

- **Lightweight** work means narrow codebase research, small documentation or status updates, focused review of a small diff, isolated test execution or reproduction, or a small single-scope edit with no shared-contract, security, migration, concurrency, platform, or release implications. Use the appropriate lightweight canonical role profile; those profiles are pinned to `swe-2-flash-medium` (SWE-2 Flash).
- **Heavyweight** work means cross-layer or multi-file implementation/refactoring, shared-contract or architecture changes, security/cryptography/authorization/secret-lifecycle work, migration/recovery/backup/storage/concurrency/process/platform work, release validation, ambiguous cross-layer debugging, or final integration evidence. Use `.devin/agents/heavy-task-agent.md`, pinned to `swe-2-1-max` (SWE-2.1 Max), and name the canonical role file the agent must follow in the delegation prompt.

Do not use `subagent_general` for write-capable project delegation because it inherits the parent model instead of this routing policy. If a task's classification is ambiguous, treat it as heavyweight or do it directly.

## Ownership

The orchestrator owns delegation sequencing, dependency ordering, integration, conflict resolution, final verification, and completion status. Specialist agents own bounded scopes and must produce handoff evidence using `.devin/agents/handoffs/task-handoff.md` when the work is substantive.
