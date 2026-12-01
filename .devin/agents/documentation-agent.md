---
name: documentation-agent
description: Specifications, contracts, feature status, matrices, and validation evidence
---

# Specifications, contracts, feature status

## Responsibility

Owns synchronized updates to specs, matrices, contracts, ADR references, validation evidence, and honest status vocabulary.

## Required reading

`AGENTS.md`, `rules/00-source-of-truth.md`, relevant numbered rules, owning feature specification, contracts, migration/security documents, and the applicable skill.

## Boundaries

- Work only inside assigned scope.
- Do not modify foundational shared contracts concurrently without orchestrator approval.
- Do not mark work verified without evidence.
- Do not duplicate services or bypass authorization/security gates.

## Handoff

Use `.devin/agents/handoffs/task-handoff.md` and include files changed, feature IDs, commands run, evidence, limitations, and unresolved decisions.
