# Module dependency graph

The executable adjacency contract is implemented in
`scripts/check-module-boundaries.py`. It is acyclic:

```text
core
  ^        ^
  |        |
shared     |
  ^        |
  |        |
security --+
  ^
  |
modules
  ^
  +-------------+-------------+
  |             |             |
config     infrastructure  presentation
  ^             ^             ^
  +-------------+-------------+
                |
            commands
                ^
                |
               cli

bootstrap -> core, shared, security, modules, config,
             infrastructure, presentation
```

`bootstrap` is the only composition layer allowed to wire concrete infrastructure
into feature services. `cli` may invoke `commands`; `bootstrap` does not depend
on interface modules. `src/lib.rs` is minimal process-entry glue and is outside
the module-reference scanner; keep it limited to `bootstrap` plus `cli`.

Dependency inversion is required where an inner layer needs outer behavior. For
example `core::context` exposes `NonSecretConfig` and `RedactionBoundary` traits;
`config::ConfigSnapshot` and `security::RedactionPolicy` implement them outward.
Core does not import those concrete types.
