# Agent workflow

Agents select skills based on task type, read feature contracts before editing, reuse existing services, and follow the eight-stage pipeline in `.devin/agents/pipelines/feature-development.md`. Maximum five concurrent subagents unless explicitly configured. No two agents modify foundational shared contracts concurrently without orchestrator coordination.

The orchestrator owns dependency ordering, integration, conflict resolution, and final verification. Specialist agents own bounded scopes and produce handoff evidence using `.devin/agents/handoffs/`.
## Harness registration

Canonical skills live in `.devin/skills/<skill-name>/SKILL.md`; canonical roles, pipelines, handoffs, and checklists live in `.devin/agents/`. These are the single source of truth and the active Devin CLI harness location. Do not recreate duplicate root-level `skills/` or `agents/` directories.

Other harnesses may use different registration directories. Registration is operational plumbing only; the portable repository artifacts remain authoritative.

