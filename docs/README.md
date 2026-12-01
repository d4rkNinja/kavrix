# Kavrix documentation index

This directory is the permanent product and engineering documentation system. It is normative only when consistent with the source-of-truth hierarchy in `rules/00-source-of-truth.md`.

## Start here

1. `../AGENTS.md` — mandatory engineering entry point
2. `../rules/00-source-of-truth.md` — authority hierarchy and evidence rules
3. `product/vision.md` — product direction
4. `product/terminology.md` — canonical user-facing language
5. `product/feature-catalog.md` — stable feature registry
6. `engineering/development-workflow.md` — human/agent workflow
7. `migration/legacy-inventory.md` — audited legacy evidence index

## Areas

- `product/` — vision, principles, terminology, personas, journeys, scope, feature registry, roadmap
- `features/` — detailed feature specifications and interface parity
- `architecture/` — modular-monolith structure, service boundaries, concurrency, interfaces, errors
- `contracts/` — application operations, CLI, desktop IPC, DTOs, validation, errors, events
- `security/` — threat model, trust boundaries, invariants, formats, authorization, secret lifecycle
- `migration/` — legacy inventory, compatibility, feature parity, credential migration, phase gates
- `engineering/` — workflow, testing, agents, dependencies, release, traceability, validation evidence
- `adr/` — architecture decision records and unresolved decision register

## Evidence rule

These documents distinguish legacy behavior, current Rust scaffold behavior, implemented behavior, verified behavior, planned enhancements, and deferred scope. A document must not turn a planned interface or scaffolded command into an operational claim.
