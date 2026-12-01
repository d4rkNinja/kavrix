# Application services

Application services are the single business-operation owners used by CLI, TUI, desktop, backup/recovery, agents, and future adapters.

## Service pattern

A cohesive feature module uses this shape where justified:

```text
modules/<feature>/
├── mod.rs
├── service.rs       # cohesive application service
├── entity.rs        # domain aggregate/entities
├── contracts.rs     # typed requests/responses
├── repository.rs    # inward persistence port when needed
├── validation.rs    # domain invariants
├── error.rs         # typed module errors
└── tests.rs
```

Do not copy this shape mechanically. Small modules may use fewer files; complex modules may add submodules. Do not wrap stateless functions in fake service objects and do not use traits unless substitution/testability requires them.

## Required operation flow

```text
interface adapter
  -> typed application request
  -> application service
  -> domain validation
  -> authorization evaluation
  -> transaction/repository operation
  -> cryptography/infrastructure port
  -> sanitized audit/result
```

Interface adapters cannot skip validation/authorization or call repositories directly. Rust validation remains authoritative even if TUI/desktop validate for convenience.

## Core service inventory

The target service families are credential, vault, storage/profile, key, recovery, policy, grant/access, execution, agent/broker, session, activity/audit, transfer/import-export, backup, generator/project tools, system/onboarding/diagnostics, and migration. Their operation contracts are owned by `docs/contracts/application-operations.md`.

## Dependency injection

`bootstrap` constructs services explicitly with narrow ports. Services receive invocation-scoped context, never global mutable state. Long-lived caches must be bounded, authenticated where applicable, invalidated on external change, and documented.
