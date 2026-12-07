# Kavrix

Kavrix is a local-first secrets firewall for developers, applications, and AI
agents. This branch contains the Rust single-package foundation. The legacy
Node.js/TypeScript implementation remains preserved on the legacy `main`
branch as migration evidence.

## Implementation status

This is a **Phase 1 development preview**, not a production-ready replacement.
The centralized parser, command tree, composition root, service boundaries,
error envelope, redaction primitives, validation helpers, and architectural
verification gates are implemented. Vault encryption, storage adapters,
keychains, process execution, policies, grants, backup/recovery workflows,
agent broker operation, and the interactive TUI are **not yet migrated**.

Registered but unmigrated commands fail closed with a typed `UNIMPLEMENTED`
error and exit code 1. They never fabricate successful security operations.
At present `kavrix frames` is the first executable introspection workflow.

## Package architecture

Kavrix is exactly one Cargo package and one executable:

- one root `Cargo.toml` and committed `Cargo.lock`;
- one binary target: `kavrix` at `src/main.rs`;
- no internal Cargo workspace or internal Kavrix crates;
- feature logic in reusable modules under `src/modules/`;
- centralized parsing and typed dispatch under `src/cli/` and `src/commands/`;
- explicit invocation-scoped composition in `src/bootstrap.rs`.

The pinned legacy executable surface contains **106 executable leaf commands**.
Each leaf has a dedicated nested folder matching its route, for example:

```text
src/commands/db/vault/create/{mod.rs,args.rs,command.rs}
src/commands/item/history/list/{mod.rs,args.rs,command.rs}
src/commands/policy/check/{mod.rs,args.rs,command.rs}
```

Non-executing help groups do not receive fake leaf implementations. Command
handlers are thin adapters and delegate to feature services.

## Command compatibility

The authoritative historical inventory is
`docs/migration/command-inventory.md`. Important compatibility rules include:

- no command aliases in the pinned 0.3.4 executable;
- secrets are never ordinary argv or option values;
- secret input uses masked prompts, protected key files, native keychains, or
  exact bounded stdin frames (`kavrix frames`);
- JSON errors use `{error:{code,exitCode,message}}`;
- usage errors exit 2, while the temporary explicit unimplemented-command
  failure exits 1;
- hidden legacy routes remain registered for compatibility.


## Documentation and engineering operating system

The permanent product/engineering documentation system starts at
`docs/README.md`. Contributors and AI agents must start with `AGENTS.md`, then
follow `rules/00-source-of-truth.md`, the relevant feature specification and
contracts, the applicable canonical skill in `.factory/skills/`, and the agent
pipeline in `.factory/droids/`. Those `.factory` files are the canonical harness
locations, not duplicate adapters.

## Verification

Run the full local foundation gate:

```sh
scripts/verify-foundation.sh
```

The gate currently verifies formatting, module boundaries, compilation,
Clippy, tests, release build, dependency advisories, and dependency policy.
Cross-platform, MongoDB, keychain, and real workflow claims require future
platform/integration evidence and are not implied by this foundation gate.
