# Secure execution management

**Feature IDs:** `KAV-EXEC-001` through `KAV-EXEC-008`  
**Specification status:** target specification with evidence-bound implementation status

## Purpose and user problem

Users need credentials injected only into explicitly authorized child processes without shell interpolation, plaintext arguments, temporary files, broad environment exposure, or false sandbox claims.

## Existing implementation status

Legacy ships shell-free execution, multiple secret/field injection, environment mappings, project configs, executable resolution/hash checks, pre-execution policy/grant evaluation, confirmation, lifecycle/signals/exit propagation, time/output limits, redaction, audit, and cross-platform restrictions. Rust is scaffolded only.

## Proposed improvements

- Guided command construction and policy explanation.
- More explicit stable-ID field references while preserving legacy syntax.
- Clear output-limit termination contract and platform matrix.

## User journeys

Run one command with one or multiple credentials; inject selected structured fields; use project mappings; confirm when required; timeout or output-limit a child; propagate exit code/signal; audit sanitized outcome.

## Business rules

- Authorization precedes decryption and spawn.
- Use argv arrays only; never a shell for untrusted input.
- Secrets enter only the authorized child environment, not user-wide environment/arguments/temp files.
- Captured output is bounded, concurrently drained, redacted, and control-sanitized.
- Process injection is not OS sandboxing; the child can use secrets it receives.
- Child exit codes/signals propagate exactly as documented, including output-limit termination.

## Domain entities

`ExecutionRequest`, `ResolvedExecutable`, `ExecutableFingerprint`, `EnvironmentInjection`, `CredentialReference`, `FieldReference`, `WorkingDirectory`, `ExecutionPolicyDecision`, `ChildProcess`, `ExecutionResult`, `OutputCapture`, `ExecutionAudit`.

## Request and response contracts

Run/dry-run/validate project mapping. Request contains argv vector, cwd, env mappings, credential/field references, timeout/output limits, confirmation state, policy/grant authority. Response includes exit semantics, redacted bounded output, termination reason, sanitized audit id; not plaintext.

## Validation rules and permissions

Validate executable path/hash/script restrictions, argv bounds/control bytes, cwd existence/binding, env names/sizes/counts, duplicate mappings, output/time limits, target authorization, and platform support. Fail closed if executable identity changes between verification and spawn where detectable.

## CLI, TUI, and desktop interactions

- **CLI** — CLI: owns exact process execution semantics, stdin/scripting behavior, exit/signal propagation, dry-run, machine-readable output, and automation.
- **TUI** — TUI: may construct and launch approved operations but must show policy explanation, confirmation, bounded redacted output state, cancellation, and termination honestly.
- **Desktop** — Desktop: may provide guided execution workflows through typed IPC, but Rust owns validation/authorization/spawn and the UI must not imply sandboxing.
## Service dependencies

Authorization evaluator, grant consumption, credential decryption, executable identity service, process runner, audit/redaction, project config parser, platform adapter, storage freshness.

## Edge cases and failure scenarios

ENOENT/EACCES, hash mismatch, symlink/script interpreter, stdout/stderr flood, deadlock, large env, signal death, timeout/output-limit race, revoked grant mid-queue, confirmation cancellation, Windows process differences, malicious child exfiltration outside scope.

## Compatibility considerations

Preserve pinned legacy behavior unless an explicit approved deviation/migration exists. Record command and data deviations in the migration matrices.

## Acceptance criteria

- One shared Rust service owns business behavior.
- Required positive/negative/security/concurrency/interface evidence exists before verification.
- Interface adapters share validation, authorization, transactions, cryptography, and audit outcomes.
- Feature status, contracts, matrices, and validation evidence are updated with implementation.

## Test scenarios

Use synthetic secrets and isolated/disposable infrastructure. Include malformed input, tampering, authorization denial, expiration/revocation/conflict, cancellation, bounds, redaction/plaintext-canary, migration/compatibility, and real-platform integration tests appropriate to the feature.

## Rust project-environment managed execution update

The current implementation now provides typed managed execution for vault projects. It resolves one to eight dynamic environments in order, rejects duplicate variable names, enforces underlying credential-field reveal restrictions, creates an encrypted execution record, spawns shell-free with a minimal inherited environment, injects resolved variables only into the child environment, supports bounded captured output and timeout termination, mirrors child exit status in the CLI, and redacts exact injected values from captured output. Reveal-policy and confirmation refusals produced after project/environment selection are persisted as terminal `denied` execution records with zero delivered variables; malformed requests, unsupported agent/policy/grant flags, missing projects, and working-directory/config validation failures still occur before a durable execution context exists and are not execution records.

Unix direct-child/process-group termination uses `rustix`; detached-descendant cleanup remains best-effort process hygiene, not sandboxing. Windows `.cmd`/`.bat` targets remain refused and no Windows Job Object evidence is claimed. Stored policy, grant, approval, broker, and authenticated agent execution remain fail-closed because those underlying services are not yet implemented; supplying policy/grant flags is an error rather than a decorative no-op.

Non-secret project configuration discovery supports exactly one `kavrix.yaml`, `kavrix.yml`, or `kavrix.json` in the working directory unless `--config` selects a file or `--no-config` disables discovery. The supported YAML subset is strict: scalar `project`/`name`, scalar `defaultEnvironment`, and an `environments` list. JSON accepts equivalent object forms. Configuration never supplies secret values or bypasses explicit confirmation/authorization.
