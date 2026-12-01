# ADR 0005: Single-package modular monolith

Status: Accepted  
Supersedes: ADR 0001 and the crate-specific portions of ADRs 0002-0004

## Decision

Kavrix is implemented as one Cargo package and one executable. Internal
capabilities are modules in the same crate, not independent Cargo crates. The
only executable target is `kavrix` at `src/main.rs`. There is one root
`Cargo.toml` and one committed `Cargo.lock`.

## Rationale

The prior multi-crate experiment fragmented a security-sensitive application
before module ownership and runtime seams were proven. It added manifest,
dependency, release, and boundary complexity without delivering independently
reusable packages. A modular monolith preserves one deployment unit, one lockfile,
one version, one release process, and one authorization/execution path while
still enforcing internal boundaries.

## Module dependency direction

`scripts/check-module-boundaries.py` is the executable adjacency contract:

- `core`: no outbound top-level module references;
- `shared` -> `core`;
- `security` -> `core`, `shared`;
- `modules` -> `core`, `shared`, `security`;
- `config` -> `core`, `shared`, `security`;
- `infrastructure` -> `core`, `shared`, `security`, `config`, `modules`;
- `presentation` -> `core`, `shared`, `security`, `modules`;
- `commands` -> `core`, `shared`, `security`, `modules`, `presentation`;
- `cli` -> `commands` plus inward modules;
- `bootstrap` may compose all non-interface implementation layers.

`src/main.rs` only enters the library. `src/lib.rs` currently connects process
arguments to `bootstrap` and `cli`; it must remain minimal composition glue.
Core uses inward traits for configuration and redaction so concrete outer
implementations do not invert the dependency direction.

## Command architecture

The pinned legacy executable surface has 106 executable leaf commands. Every
leaf has a dedicated nested folder matching its route and owns `args.rs` and
`command.rs`; `output.rs` is added only when command-specific rendering is real
(for example `frames`). Non-executing help groups are registration modules, not
fake executable leaves. `src/commands/mod.rs` contains the static route catalog,
typed `CommandRoute`, and dispatch mapping. `src/cli/` owns process argv,
centralized parsing, parse errors, dispatch, rendering, and exit mapping.

## Consequences

Compiler-enforced crate visibility is weaker, so boundaries are enforced by
module visibility, dependency-inversion traits, tests, review, and the boundary
script. The script must be hardened over time; it is not a substitute for sound
module design. Business workflows remain unmigrated until implemented behind
feature services with real infrastructure adapters.
