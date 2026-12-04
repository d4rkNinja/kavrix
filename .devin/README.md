# Devin CLI project configuration

This directory is the single canonical in-repository location for Kavrix agent skills, roles, pipelines, handoffs, and checklists used by the active Devin CLI harness.

- skills: `.devin/skills/<skill-name>/SKILL.md`
- agent roles: `.devin/agents/<role>.md`; heavyweight delegated work uses `.devin/agents/heavy-task-agent.md`
- pipelines: `.devin/agents/pipelines/`
- handoffs: `.devin/agents/handoffs/`
- checklists: `.devin/agents/checklists/`

Do not recreate root-level `skills/` or `agents/` directories unless the maintainer explicitly changes this layout. Update these canonical files directly.
