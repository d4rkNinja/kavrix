# Performance engineering rules

Normative rules for every Kavrix interface and backend. `PERF-` identifiers
are cited in reviews and handoffs. These rules never override the security
invariants; a performance change that weakens authentication, authorization,
revision checks, filesystem protection, or secret handling is rejected.

- **PERF-001 Profile before optimizing.** Record a baseline (operation,
  dataset, host, build profile, iterations) before changing a hot path. Do not
  claim a speedup without equivalent before/after measurements.
- **PERF-002 Initialize only required services.** CLI startup must not compose
  application services for help, version, parse errors, or a non-interactive
  bare invocation. Commands construct only the context they dispatch.
- **PERF-003 Do not perform unnecessary cryptographic operations.** Reuse
  authenticated key material only inside one bounded authorized operation.
  Never skip authentication, reduce KDF parameters, or reuse nonces.
- **PERF-004 Avoid redundant storage reads and writes.** Read one logical
  snapshot when an operation needs the database and its vaults. Do not parse
  the same container repeatedly for one business operation.
- **PERF-005 Minimize unnecessary allocations and cloning.** Build lookup
  indexes once per operation; move query normalization out of loops; prefer
  borrowed slices and iterators where ownership is not required.
- **PERF-006 Do not introduce concurrency without justification.** Measure the
  benefit. Bounded parallelism must preserve ordering, cancellation, and
  fail-closed error behavior.
- **PERF-007 Avoid blocking operations on UI or async runtime threads.** TUI
  rendering must not perform storage or cryptography. Never hold a lock across
  a blocking user interaction.
- **PERF-008 Bound caches, queues, and background work.** Every cache needs an
  owner, a size limit, invalidation rules, and a lifetime tied to an
  authenticated context.
- **PERF-009 Avoid unnecessary frontend rerenders.** Memoize only after
  profiling. Keep state ownership stable and subscribe to the narrowest
  context.
- **PERF-010 Avoid N+1 IPC requests.** Prefer one typed aggregate query for
  related safe metadata. Never return a complete decrypted vault to reduce
  request count.
- **PERF-011 Keep CLI startup lightweight.** Help and version paths must not
  open storage, keychains, sockets, crypto contexts, or the TUI.
- **PERF-012 Use event-driven TUI rendering.** Redraw only after input or
  state changes. Poll for terminal events with a deadline, not a fixed tick.
- **PERF-013 Benchmark build configuration changes.** Compare clean and
  incremental builds, release size, and runtime before changing profiles.
- **PERF-014 Never weaken security for performance.** Authorization precedes
  decryption, explicit deny wins, expired authority denies, and all existing
  authentication and revision checks stay in the optimized path.
- **PERF-015 Never fabricate benchmark results.** Report measured medians and
  p95 with the host, build, dataset, and method. State environmental blockers.
- **PERF-016 Never ship mock production functionality.** A fast mock is not an
  optimization. Unsupported behavior returns a typed error or an honest
  unavailable state.
- **PERF-017 Remove unnecessary dependencies.** Audit direct and transitive
  weight, enabled features, licenses, advisories, and actual import sites
  before adding or removing a package.
- **PERF-018 Add regression benchmarks for confirmed bottlenecks.** A
  deterministic count or an ignored, documented benchmark is preferred over a
  flaky timing assertion in the default suite.
- **PERF-019 Preserve one shared Rust implementation.** Optimize the shared
  engine; never fork business logic per interface for speed.
- **PERF-020 Do not introduce complexity without measurable benefits.** If a
  change cannot be shown to help, revert it.
- **PERF-021 Distinguish cold-start and warm-start performance.** Report both
  when process, filesystem, or connection caches change the result.
- **PERF-022 Preserve data integrity and failure recovery.** Atomic
  publication, fsync, rollback detection, fork detection, and ambiguous-outcome
  handling are not optional costs.
- **PERF-023 Do not use stale authorization decisions.** Any cache of a policy,
  grant, session, or executable identity is bound to its revision and
  authentication state.
- **PERF-024 Do not introduce unbounded memory consumption.** Usage history,
  credential pages, child output, and frontend caches have explicit limits.
- **PERF-025 Verify optimizations on actual supported execution paths.** A
  microbenchmark does not prove end-to-end behavior; exercise the real command,
  IPC path, or renderer.

## Measurement record

- Baselines and results live in `docs/performance/`.
- Use `docs/performance/benchmarking.md` for the method and reporting template.
- Security work is measured separately from avoidable application overhead;
  do not compare an authenticated operation with an insecure cached one.
