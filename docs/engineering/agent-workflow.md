# Agent workflow

Agents select skills based on task type, read feature contracts before editing, reuse existing services, and follow the eight-stage pipeline in `.factory/pipelines/feature-development.md`. No two agents modify foundational shared contracts concurrently without orchestrator coordination.

The orchestrator owns dependency ordering, integration, conflict resolution, delegation, and final verification. Specialist agents own bounded scopes and produce handoff evidence using `.factory/handoffs/`.

## Subagent delegation policy

`rules/12-agent-orchestration-rules.md` owns the binding delegation, concurrency, and model-routing rule. In operational terms, subagents are deliberate, bounded delegation, not default fan-out. At most three subagents may be concurrently active in total, including foreground and background agents. If three are active, wait for one to complete or perform the next item directly. Parallel write scopes must be disjoint. Nested fan-out is not allowed unless an explicitly approved profile permits it.

Classify delegated work before spawning:

- **Lightweight** — narrow codebase research, small documentation or status updates, focused review of a small diff, isolated test execution or reproduction, or a small single-scope edit with no shared-contract, security, migration, concurrency, platform, or release implications. Use the appropriate lightweight canonical role profile; those profiles are pinned to `swe-2-flash-medium` (SWE-2 Flash).
- **Heavyweight** — cross-layer or multi-file implementation/refactoring, shared-contract or architecture changes, security/cryptography/authorization/secret-lifecycle work, migration/recovery/backup/storage/concurrency/process/platform work, release validation, ambiguous cross-layer debugging, or final integration evidence. Use `heavy-task-agent`, pinned to `swe-2-1-max` (SWE-2.1 Max), and name the canonical role file the agent must follow in the delegation prompt.

Do not use `subagent_general` for write-capable project delegation because it inherits the parent model instead of this routing policy. Prefer direct execution when the orchestration cost exceeds the benefit.

## Harness registration

Canonical skills live in `.factory/skills/<skill-name>/SKILL.md`; canonical droid roles live in `.factory/droids/`, with pipelines, handoffs, and checklists in `.factory/pipelines/`, `.factory/handoffs/`, and `.factory/checklists/`. These are the single source of truth and the active Factory harness location. Do not recreate duplicate root-level `skills/` or `agents/` directories.

Other harnesses may use different registration directories. Registration is operational plumbing only; the portable repository artifacts remain authoritative.
