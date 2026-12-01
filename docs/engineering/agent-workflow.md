# Agent workflow

Agents select skills based on task type, read feature contracts before editing, reuse existing services, and follow the eight-stage pipeline in `agents/pipelines/feature-development.md`. Maximum five concurrent subagents unless explicitly configured. No two agents modify foundational shared contracts concurrently without orchestrator coordination.

The orchestrator owns dependency ordering, integration, conflict resolution, and final verification. Specialist agents own bounded scopes and produce handoff evidence using `agents/handoffs/`.
## Harness registration

Canonical skills live in `skills/<skill-name>/SKILL.md`; canonical roles live in `agents/roles/`. The active Devin CLI harness discovers thin adapters in `.devin/skills/` and `.devin/agents/`. Adapters are not a second source of truth. When a canonical skill or role changes, inspect the adapter and keep the reference intact rather than copying content into it.

Other harnesses may use different registration directories. Registration is operational plumbing only; the portable repository artifacts remain authoritative.

