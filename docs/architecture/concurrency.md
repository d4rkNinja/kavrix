# Concurrency and shared-state architecture

CLI, TUI, desktop, brokers, and child processes may run concurrently. Process-local state is not authoritative synchronization.

## Rules

- Persistent storage is authoritative.
- Mutations use transactions, exact expected revisions, and backend-supported compare-and-write.
- Cross-process locks protect operations that cannot be fully transactional.
- Authorization state is read fresh at decision time; stored denies apply live.
- Grant consumption is atomic and concurrency-safe.
- Caches are bounded, authenticated where security-relevant, keyed to exact revisions, and invalidated on external changes.
- Incomplete operations are reconciled or fail closed; they must not expose half-active authority.

## Brokers

A broker is a separate operating-system process launched through the same `kavrix` executable using an internal mode. It has bounded queues, request sizes, rate limits, timeouts, session authentication, cleanup, and child ownership. It is not a permanent daemon and does not compensate for missing storage transactions.

## Interface coordination

CLI/TUI/desktop can display stale data briefly, but mutation/security decisions must re-read authoritative state. Conflict errors are typed and surfaced with safe remediation. Closing interfaces does not unlock/lock shared vault state implicitly.
