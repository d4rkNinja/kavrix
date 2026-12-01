# ADR 0002: Dependency direction

Status: Superseded by ADR 0005

The dependency-inversion motivation remains useful, but all crate names, crate
graphs, workspace composition rules, and workspace enforcement statements in the
original decision are obsolete. Use `docs/architecture/dependency-graph.md` and
`scripts/check-module-boundaries.py` as the active contract.
