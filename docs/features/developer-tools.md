# Developer tools

**Feature IDs:** `KAV-DEV-001` through `KAV-DEV-007`  
**Specification status:** target specification with evidence-bound implementation status

## Purpose and user problem

Developers need scriptable generation, project configuration, deterministic machine output, protected stdin contracts, stable exit codes, validation, dry-runs, and documentation for CI/CD without secrets in argv or repo files.

## Existing implementation status

Legacy ships password/token generation with length/classes/hex/base64url, direct encrypted storage, project config discovery/validation, environment mappings, project policies, agent permissions, dry-runs, JSON output, strict stdin frames, and exit codes. Rust scaffold has frames introspection and output envelopes only.

## Proposed improvements

- Unified project schema documentation and examples.
- Stronger CI/CD guidance.
- Stable typed operation contracts shared by interfaces.

## User journeys

Generate password/token; store directly encrypted; create `.kavrix` project config; map env vars to credential fields; validate/dry-run; use exact stdin frames; consume compact JSON/exit codes in CI.

## Business rules

- Project files contain references, never secret values.
- Secret input uses protected prompts/files/stdin frames only.
- Configuration discovery is deterministic and documented; `--no-config` does not bypass required policy.
- Machine output is compact one-document-per-line JSON with stable schema/redaction.
- Project configuration cannot weaken vault required-policy enforcement.

## Domain entities

`ProjectConfig`, `SecretMapping`, `ProjectPolicy`, `AgentPermission`, `GenerationRequest`, `GenerationResult`, `StdinFrameSet`, `MachineOutputEnvelope`, `ExitCode`.

## Request and response contracts

Generate/store/project validate/dry-run/frames introspection. Requests are typed and bounded. Responses expose generated secret only through explicit authorized operation or store it directly; config output is redacted.

## Validation rules and permissions

Validate lengths/classes/counts, encoding formats, config schema/version/discovery path, env var names, reference syntax, duplicate mappings, frame count/order/UTF-8/CR-LF/1MiB/max-7 constraints, and CI non-interactivity.

## CLI, TUI, and desktop interactions

- **CLI** — CLI: is primary for generation, direct storage, project validation/dry-run, stdin frames, JSON output, exit codes, and CI automation.
- **TUI** — TUI: may expose generators and project validation using the same services but does not own stdin-frame or process-exit contracts.
- **Desktop** — Desktop: may expose guided generation/project validation through typed IPC; generated secrets are masked and stored directly unless explicit authorized reveal occurs.
## Service dependencies

Generator/crypto randomness, credential service, project parser, validation, output envelope, execution/agent services, error-code mapping.

## Edge cases and failure scenarios

Weak user-selected length, ambiguous character classes, non-interactive missing stdin, wrong frame order, CRLF normalization, oversized frame, secret in project file, config precedence confusion, shell interpolation in CI, generated secret displayed unintentionally.

## Compatibility considerations

Preserve pinned legacy behavior unless an explicit approved deviation/migration exists. Record command and data deviations in the migration matrices.

## Acceptance criteria

- One shared Rust service owns business behavior.
- Required positive/negative/security/concurrency/interface evidence exists before verification.
- Interface adapters share validation, authorization, transactions, cryptography, and audit outcomes.
- Feature status, contracts, matrices, and validation evidence are updated with implementation.

## Test scenarios

Use synthetic secrets and isolated/disposable infrastructure. Include malformed input, tampering, authorization denial, expiration/revocation/conflict, cancellation, bounds, redaction/plaintext-canary, migration/compatibility, and real-platform integration tests appropriate to the feature.
