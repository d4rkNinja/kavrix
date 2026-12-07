# Factory CLI project configuration

This directory is the single canonical in-repository location for Kavrix agent skills, droid roles, pipelines, handoffs, and checklists used by the active Factory CLI harness.

- skills: `.factory/skills/<skill-name>/SKILL.md`
- droid roles: `.factory/droids/<role>.md`; heavyweight delegated work uses `.factory/droids/heavy-task-agent.md`
- pipelines: `.factory/pipelines/`
- handoffs: `.factory/handoffs/`
- checklists: `.factory/checklists/`

Do not recreate root-level `skills/` or `agents/` directories unless the maintainer explicitly changes this layout. Update these canonical files directly.

## Factory registration notes

- Skill packages are discovered from `.factory/skills/<skill-name>/SKILL.md` and may include a `checklists/` subdirectory.
- Droid role files carry Factory-compatible `name`, `description`, and `model` frontmatter. The orchestrator and lightweight roles are pinned to `swe-2-flash-medium`; heavyweight delegated work is pinned to `swe-2-1-max` in `.factory/droids/heavy-task-agent.md`.
- Pipelines, handoffs, and checklists are portable engineering artifacts, not harness registration files. They remain authoritative regardless of which harness executes them.
