# Usage and execution observability

## Purpose

Usage observability records authenticated, bounded, secret-free evidence about project execution and security-relevant lifecycle transitions. It lets users inspect what ran, which project/environments/credential references were involved, when execution started and finished, how it ended, and which redacted timeline events occurred without turning the vault into a plaintext audit log.

## Existing implementation status

Implemented in the Rust engine: `UsageEventRecord` and `ExecutionRecord` additive encrypted collections, bounded retention, execution lifecycle upsert, event timelines, statistics, and sanitized export. All three interfaces consume the same `UsageService`: the CLI provides list/show/stats/active/status/export, the Ratatui Usage view provides executions/events/active tabs with filters, detail timeline, and statistics, and the desktop provides a global Usage screen with filters, pagination, detail sheet, and statistics. Reveal-policy and confirmation refusals after validated project/environment selection are persisted as terminal `denied` execution records; malformed or unsupported requests rejected before that durable context exists are not execution records. CLI black-box evidence covers execution persistence, redacted output, denial persistence, export permissions, and canary scans on macOS, plus a native Windows PowerShell managed-execution regression covering environment isolation, Unicode/multiline/large values, exit-code propagation, timeout classification, batch-script refusal, usage persistence, and canary scans. Faceted analytics, authenticated agent attribution, live Tauri runtime evidence, crash reconciliation, and broader cross-platform matrices remain incomplete.

## Proposed improvements

Implement complete faceted filtering and cursor contracts, policy/grant/session/agent event integration, storage compaction evidence, real MongoDB concurrency tests, and documented retention/export authorization behavior. Clarify whether deletion should tombstone product entities while retaining independent historical names/IDs.

## User journeys

A user runs a managed command, later lists executions, opens one execution detail, inspects the ordered timeline, and confirms exit status/duration/failure classification. A security-conscious user verifies that neither stdout/stderr nor plaintext environment values are persisted. A user filters usage by project or execution and inspects aggregate counts.

## Business rules

Usage data is metadata, not secret output. Events and execution records must be bounded, authenticated with the vault payload, ordered per execution, and sanitized before rendering. Lifecycle record/event pairs are committed in one whole-vault mutation where the lifecycle emits them together, and observability writers use bounded deterministic backoff only for cross-process lock/revision contention; validation, corruption, lockout, and ambiguous-storage failures still fail closed. Retention compaction is deterministic and documented. Project/environment deletion must not invalidate historical referential integrity; currently deletion is blocked once references exist.

## Domain entities

`ExecutionRecord` stores immutable invocation metadata and mutable lifecycle state: IDs/correlation ID, project/environment IDs/names/revisions, credential-reference identities/revisions, requester/source/agent attribution, non-secret argv metadata, process IDs where available, lifecycle timestamps, duration, exit/failure classification, termination/cleanup metadata, counts, and revision. `UsageEventRecord` stores one sequenced timeline event and optional sanitized metadata.

## Request and response contracts

`UsageService` accepts typed list requests, execution lookups, event appends, and execution upserts. Responses include event pages with cursors, execution summaries/details/timelines, and aggregate statistics. CLI JSON uses camelCase projections. Desktop responses are validated typed DTOs. Secret values, passphrases, keys, stdout, stderr, and secret-bearing environment values are excluded by contract.

## Validation

Validation enforces unique IDs, canonical timestamps, execution status vocabulary, bounded counts/lengths, safe revisions, execution/project/environment referential integrity, optional event references, no control-bearing hostile metadata beyond defined bounds, and encrypted payload coherence. Cursor references must resolve in the descending result order or fail closed.

## CLI

- **CLI** Implemented `usage list` (with project/environment/status/active/since/until/cursor/limit filters), `usage list --executions`, `usage list --export <path|->` (sanitized JSON, owner-only new file, never overwrites), `usage stats`, and `usage show` provide event, execution, aggregate, detail, timeline, and export projections. Output is JSON-oriented for machine use and deliberately excludes captured output.

## TUI

- **TUI** The Usage view is first-class in Ratatui: Executions/Events/Active tabs, project/environment/status filters, execution detail with ordered non-secret timeline, and aggregate statistics. The Active tab explicitly explains why no terminate action is offered, because the engine exposes no safe authorized termination path.

## Desktop

- **Desktop** A global Usage screen provides statistics, filters, a paginated execution table, and an execution detail sheet with the real timeline over typed IPC. The Usage screen and both mode dashboards reload visible analytics on a bounded 30-second interval while the window is visible, in addition to manual refresh; this is polling rather than an event-driven cross-process stream, so updates can be delayed and hidden windows do not poll. The titlebar notification center lazily projects the same typed credential/project attention findings into a read-only popover; it has no unread-state model and stores no notification content in the window. Export and faceted analytics are not exposed in the desktop UI; live production-webview runtime evidence is still missing.

## Service dependencies

`UsageService` composes over `CredentialService` encrypted read/mutation ports. `ExecutionService` writes execution records and lifecycle events. Interface adapters use the shared service and never write parallel audit stores or plaintext sidecars.

## Edge cases

A crash after process spawn can leave a truthful non-terminal record rather than falsely reporting completion; recovery/reconciliation remains future work. Process IDs are observational metadata and can be reused by the operating system. Terminal statuses are validated. Bounded compaction can invalidate cursors; expired cursors fail closed. Legacy audit events are separate compatibility data and are not automatically merged into this collection.

## Compatibility considerations

The additive encrypted schema does not rewrite legacy audit/history data. Existing vaults parse with empty usage/execution collections. Schema version 4 readers are required after project/usage data is written. No plaintext sidecar activity log is introduced. Cross-interface consumers must tolerate unknown future event types while preserving fail-closed schema validation for the stored record shape.

## Acceptance criteria

Execution list/detail reflects terminal status after a completed run; timeline order is stable; statistics match stored rows; no secret canary appears in encrypted artifacts or output; bounded retention never grows without limit; corrupt references fail validation; filtering/pagination is deterministic; interfaces render hostile metadata only after sanitization.

## Test scenarios

Required scenarios include completed/failed/timed-out/output-limited execution persistence, crash/interruption truthfulness, timeline ordering, cursor pagination and expiry, bounded compaction, concurrent mutation conflict behavior, project/environment deletion protection, hostile metadata rendering, canary scans, CLI/desktop parity, MongoDB storage behavior, and cross-platform process attribution evidence.
