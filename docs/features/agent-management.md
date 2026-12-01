# AI agent management

**Feature IDs:** `KAV-AGENT-001` through `KAV-AGENT-009`  
**Specification status:** target specification with evidence-bound implementation status

## Purpose and user problem

AI agents must perform narrowly authorized operations without receiving unrestricted vault credentials. The broker evaluates each named operation, enforces live policy/grant state, injects directly into the authorized child, bounds sessions/queues, and records sanitized activity.

## Existing implementation status

Legacy ships project agent configurations, broker launch, session tokens, named permissions, per-operation authorization, exact command restrictions, executable fingerprints, cwd/time limits, atomic per-session usage budgets, concurrent bounded execution, queue/request/rate limits, live stored denies, validation/dry-run, lifecycle cleanup, Claude Code/Codex/custom automation support, and audit. Rust is scaffolded only.

## Proposed improvements

- Clearer permission presets and project examples.
- Explicit documentation that arbitrary transparent interception/full sandboxing is not provided.
- Strong typed broker contract and interface-neutral service reuse.

## User journeys

Configure agent permissions in a project file; validate/dry-run; launch agent; agent requests named operation; broker authorizes and runs child; session budget consumes atomically; revoke permission mid-session; inspect activity.

## Business rules

- Agents should request authorized operations rather than retrieve unrestricted credentials.
- Broker/session tokens are secrets and never logged or persisted plaintext.
- Live stored deny applies even mid-session.
- Session budgets/queues/request sizes/rate limits/timeouts are bounded.
- Broker process is launched by the same `kavrix` executable internal mode.
- Actual secret delivery goes directly to the authorized child process.

## Domain entities

`AgentConfig`, `AgentId`, `NamedPermission`, `BrokerSession`, `BrokerToken`, `OperationRequest`, `OperationDecision`, `UsageBudget`, `RequestQueue`, `RateLimit`, `AgentAuditEvent`.

## Request and response contracts

Configure/validate/dry-run/run/exec/list sessions/inspect/revoke. Requests include project/agent identity, operation name, argv/cwd/env constraints, broker session proof. Responses are authorization decision, execution metadata, or redacted error; never vault secrets/broker tokens.

## Validation rules and permissions

Validate project file schema/discovery/precedence, permission names, executable hashes, argv/cwd/time/usage bounds, queue/byte/rate limits, token freshness, session state, live denial, and output redaction. Fail closed on malformed config, conflicting permission, or missing authority.

## CLI, TUI, and desktop interactions

- **CLI** — CLI: owns project validation, dry-run, agent launching, broker internal mode, automation, and exact process/session behavior.
- **TUI** — TUI: exposes configuration validation, permission review/edit, session status, live denial visibility, approval/confirmation where applicable, and activity views.
- **Desktop** — Desktop: exposes guided agent permission configuration, validation results, session monitoring/revocation, and sanitized activity through typed IPC.
## Service dependencies

Execution service, policy/grant evaluator, credential injection, project config parser, broker IPC/process infrastructure, audit/redaction, storage freshness, session lifecycle.

## Edge cases and failure scenarios

Token theft/replay within same user host, broker crash/restart, orphaned child, queue exhaustion, oversized/framed request, slow agent, conflicting configs, stale executable hash, revoked permission mid-flight, output-limit termination, malicious agent outside promised sandbox boundary.

## Compatibility considerations

Preserve pinned legacy behavior unless an explicit approved deviation/migration exists. Record command and data deviations in the migration matrices.

## Acceptance criteria

- One shared Rust service owns business behavior.
- Required positive/negative/security/concurrency/interface evidence exists before verification.
- Interface adapters share validation, authorization, transactions, cryptography, and audit outcomes.
- Feature status, contracts, matrices, and validation evidence are updated with implementation.

## Test scenarios

Use synthetic secrets and isolated/disposable infrastructure. Include malformed input, tampering, authorization denial, expiration/revocation/conflict, cancellation, bounds, redaction/plaintext-canary, migration/compatibility, and real-platform integration tests appropriate to the feature.
