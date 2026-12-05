# Performance optimization report

This report records the optimization wave applied to the Rust engine, CLI,
TUI, desktop frontend, and storage read paths. It follows the rules in
`docs/engineering/performance-rules.md` and compares against
`docs/performance/baseline.md`. Measured results are in
`benchmark-results.md`; build-profile analysis is in `build-optimization.md`.

Measured outcome: CLI medians fell from 5.05–6.30 ms to 4.9–5.1 ms; after
subtracting the measured 1.3–1.6 ms process-spawn floor that is roughly
0.3–0.5 ms (about 10%) less Kavrix work per invocation. The desktop startup
JavaScript chunk fell from 989.52 kB to 458.23 kB raw (286.28 kB to
144.96 kB gzip), the release binary shrank by 295,184 bytes (1.5%), and
per-operation storage container reads fell to one for unlock and
authenticated reads.

No optimization in this wave changed an authorization check, a KDF floor, an
authenticated envelope, a revision precondition, a filesystem protection, or a
secret-handling rule. Each change is either fewer identical reads of the same
authenticated data, fewer allocations for the same result, or less startup and
bundle work before the same first screen.

## 1. Storage snapshot reads

**Problem.** `FileDatabaseStore` reads and parses the whole encrypted
container on every port call. One credential unlock performed three full
container reads (database, vault list, selected vault), one authenticated read
performed two, and one credential mutation performed five including anchor
republishing.

**Change.** `DatabaseStorePort` gained snapshot reads
(`read_database_with_vaults`, `read_database_and_vault`) that return the
database and the needed vault records from one container read.
`FileDatabaseStore` overrides them to read and parse once; other stores keep
the default narrow-read composition. `CredentialService` unlock, payload
authentication, anchor publication, and bootstrap reconciliation now use
snapshot reads.

**Why it is safe.** A snapshot read is an I/O optimization, not a trust
boundary: every returned record is still authenticated and decrypted exactly
as before. The default implementations preserve behavior for any store that
does not override them. A counting `ProtectedFileSystemPort` test proves the
narrow path parses three times while the snapshot path parses once.

**Remaining.** MongoDB still constructs one client per vault operation; that
needs a real MongoDB integration environment to verify, so it is deferred.

## 2. Credential hot-path allocation reduction

**Problem.** `resolve_item` built a match vector for every reference, and
`list_credentials` normalized the search query per item, scanned tag
definitions linearly per item, and scanned groups per item.

**Change.** `resolve_item` stops at the second match and uses `HashSet` for
structured context/group lookups. `list_credentials` normalizes the query once,
precomputes a lowercase tag-name map, and precomputes a group index map.

**Why it is safe.** The matching predicates are unchanged; only the data
structures used to evaluate them are. Duplicate detection still rejects
ambiguous references.

## 3. Lazy CLI bootstrap

**Problem.** `kavrix::run` composed the complete `AppContext` before clap
parsed the command line, so `--help`, `--version`, and parse errors built the
whole service registry and dispatched nothing.

**Change.** `cli::run_lazy` parses first and bootstraps only for executable
routes. Help, version, and parse errors never compose `AppContext`. Bare
non-interactive invocation renders help directly.

**Why it is safe.** Bootstrap is invoked exactly once for commands that need
it; tests assert that help/version/bare invocation never bootstrap and that an
executable route bootstraps exactly once.

## 4. TUI paired refresh

**Problem.** Nineteen TUI actions called `refresh_list` immediately followed
by `refresh_details`. Each call re-reads, re-authenticates, and re-decrypts the
entire vault, so one action cost two full decrypts even when nothing changed.

**Change.** `refresh_list_and_details` performs the authoritative list read
once and reloads details only when the freshly read page shows the selected
credential's id or revision changed. Selection changes and mutations still
reload details; standalone detail refreshes (for example after a field edit)
are untouched.

**Why it is safe.** The list read is still a fresh authoritative read on every
action, and the decision to reuse the loaded projection is based on the
revision just read from storage, not on process-local staleness. The summary
and details projections carry the same credential id and revision only when
they describe the same stored state.

## 5. Desktop code splitting and startup

**Problem.** Every screen was statically imported from `App.tsx`, producing a
single 989.52 kB startup chunk (286.28 kB gzip). Startup also serialized two
independent IPC calls, and the credentials screen re-fetched the vault
inventory on every list refresh.

**Change.** Post-unlock screens and dialogs are `React.lazy` + `Suspense`
routes with direct module imports so dynamic imports actually split. Startup
resolves onboarding status and vault lock status concurrently. Vault inventory
loads once per service instead of on every search, filter, sort, page, or
mutation.

**Why it is safe.** Route boundaries and component behavior are unchanged;
only module loading and request scheduling changed. The lock/onboarding
branching still uses the onboarding status before reading the vault status, and
the `cancelled` guard is preserved.

## 6. TUI idle polling and search debounce

**Problem.** The event loop polled every 500 ms even while idle, and every
search keystroke performed a full authoritative vault read.

**Change.** The loop polls until the idle-lock deadline and redraws only on
dirty state. Search text changes stage a 150 ms debounce that the loop wakes
for; Enter and Escape refresh immediately.

**Why it is safe.** Input still wakes the poll immediately, the idle lock
still fires at the same deadline, and the debounced read is still a fresh
authoritative read of the vault rather than a cache.

## 7. MongoDB client reuse

**Problem.** Every vault read or write built a new MongoDB client (async
runtime, connection pool, URI parse), multiplying the cost of commands that
read the vault several times.

**Change.** `LocalDatabaseStoreFactory` keeps a bounded, mutex-guarded client
cache keyed by a SHA-256 digest of the URI plus database, collections, and
insecure-transport allowance, so the cache key does not retain credentials.
A unit test covers reuse by key and wholesale eviction at the bound.

**Why it is safe.** A cached client is configured exactly like a freshly built
one for the same key; only re-creation is avoided. The digest is the only URI
derivative stored in the key, and the bound prevents unbounded growth. Live
MongoDB behavior still needs transaction-capable integration evidence before
it is claimed as verified.

## Deferred with reasons

- **In-memory decrypted payload cache.** Would avoid repeated decrypts across
  TUI keystrokes, but extends plaintext lifetime and needs a dedicated
  security review of invalidation and zeroization.
- **List projection before pagination.** Deferring projection to the page would
  change which malformed item fails a list call, so it needs a deliberate
  fail-closed decision rather than a silent behavior change.
- **Tauri invoke router clone.** Avoiding the per-call message clone requires
  duplicating command routing or restructuring the generated registration.
- **React row memoization.** Needs stable callbacks across the credentials
  screen and list before `memo` can help.
- **Execution lifecycle batching.** One `kavrix run` still performs several
  reads and six separate mutations (record upsert/status plus event appends).
  Batching them into one transaction per lifecycle transition changes the
  activity and execution service contracts and must keep the child process
  outside any held lock.
- **Command-adapter double reads.** Several CLI mutation adapters read details
  to resolve a precondition and then mutate, decrypting twice. Resolving and
  checking the revision inside one mutation closure is the correct fix but
  changes the adapter/service contract.
- **`vault list` decrypts every vault** to report counts. Returning catalog
  metadata by default changes user-visible output and needs a product decision.
- **Usage listing sorts every match before paging.** A bounded top-k selection
  would preserve ordering semantics with less work.
- **Payload clone and per-item history canonicalization on every mutation.**
  Short-circuiting needs a sound structural-equality fast path for items
  before it can skip the canonical comparison.
- **Event append re-sorts the whole event vector.** A binary-search insertion
  preserves order with less work per append.
- **10 ms child-supervision polling.** Adaptive backoff would reduce wakeups;
  it does not affect correctness.
- **Unconditional Tauri/mongodb dependency weight.** Feature-gating the
  desktop stack changes packaging and needs its own decision record.
