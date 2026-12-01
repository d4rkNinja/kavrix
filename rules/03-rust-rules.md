# Rule 03 — Rust rules

## Baseline

- Rust edition 2024.
- MSRV is the `rust-version` in `Cargo.toml`; the development toolchain is pinned in `rust-toolchain.toml`.
- Safe Rust is mandatory; `unsafe` is forbidden.
- Prefer synchronous Rust. Do not add Tokio or another async runtime unless a concrete integration requires it and an ADR approves the trade-off.
- Exact dependency versions and a committed lockfile are mandatory.

## Design style

- Use structs and `impl` blocks for cohesive stateful services.
- Keep fields private by default; construct through explicit constructors.
- Use narrow visibility (`pub(crate)` or private) unless a contract truly crosses a module boundary.
- Use strongly typed identifiers and typed `thiserror` errors at module boundaries.
- Use traits only for genuine substitution, platform adaptation, or testability boundaries.
- Do not imitate Java/C#/TypeScript inheritance or wrap stateless functions in pointless service objects.

## Correctness and resource discipline

- No uncontrolled production panics.
- Avoid careless `unwrap`/`expect`; use them only where invariant proof is immediate and documented by type or test.
- Bound input, output, memory, nesting, counts, time, concurrency, and file sizes.
- Minimize cloning, allocation, startup work, dependency features, and dynamic dispatch.
- Explicitly handle cancellation, partial completion, conflicts, and malformed input.
- Do not mutate process-global environment inside business logic.

## Dependency policy

Do not adopt libraries solely because they are popular. Evaluate maintenance, license, platform support, enabled features, transitive dependency cost, MSRV, security advisories, and fit with synchronous architecture. Prefer versions published long enough to have basic ecosystem scrutiny; avoid floating or unbounded requirements.

## Verification

Before implementation completion run the gates in `scripts/verify-foundation.sh` and any feature-specific integration/platform tests. Do not weaken validation, tests, cryptographic parameters, permissions, schemas, resource bounds, or assertions merely to make a gate pass.
