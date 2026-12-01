# Devin CLI harness adapters

This directory contains project-specific registration adapters for the active Devin CLI harness.

Canonical engineering content remains in the user-visible repository structure:

- portable skills: `skills/<skill-name>/SKILL.md`
- agent roles: `agents/roles/<role>.md`
- pipelines: `agents/pipelines/`
- handoffs/checklists: `agents/handoffs/`, `agents/checklists/`

The files under `.devin/skills/` and `.devin/agents/` intentionally reference the canonical files instead of copying them. Update the canonical files first; adapters exist so the active harness can discover and invoke them without creating a second divergent operating system.
