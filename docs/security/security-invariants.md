> **Architecture-status correction:** Kavrix is now a single-package modular monolith. Crate/workspace names elsewhere in this document are historical ownership shorthand; use the module boundaries in ADR 0005. Current implementation is a development-preview foundation, not a production implementation.

# Security invariants

**Status:** Phase 1 normative invariants, updated for the current Rust foundation.
These rules are binding for every implementation change. The repository now
contains a single-package Rust command/service foundation plus an implemented —
but **not security-verified and not production-ready** — KAV-ONB-001 onboarding
workflow that exercises real cryptography, protected-file/storage persistence,
owner-key and recovery-kit creation, recovery-authenticated owner replacement, CLI secret input, and desktop typed IPC.
There is still no production vault operation, authorization, execution, agent,
backup, keychain, session, audit, migration, standalone recovery-kit create/verify/status/revoke, in-app TUI recovery, or
packaged desktop workflow.
Therefore most security invariants remain **unimplemented or unverified** outside
the onboarding scope, and even onboarding-scope evidence is macOS-bound,
partially raw-probe, and pending final gates after the latest remediation wave
(see `docs/engineering/validation-evidence.md`).

The words **MUST**, **MUST NOT**, and **SHOULD** are normative. A feature that
cannot satisfy an invariant must fail closed as unsupported/unavailable rather
than weaken the invariant.

## Invariant register

| ID | Invariant | Primary owner | Verification status now |
| --- | --- | --- | --- |
| INV-001 | Plaintext secret material never crosses persistence, network, logs, audit, argv, or terminal output by default | all modules | Partially evidenced for onboarding: black-box CLI canary scans of stdout/stderr/artifacts passed in the pre-remediation sweep; zeroizing secret types and redacted `Debug` in use; broad workflow coverage and post-remediation-wave gates unverified |
| INV-002 | Secret input uses only masked prompts, protected key files, real keychain integrations, or documented bounded stdin flows | `commands`, `presentation`, feature modules | Implemented for onboarding channels: masked interactive prompts, bounded stdin frames with black-box evidence, typed zeroizing desktop IPC secret fields; keychain integration absent; other workflows unimplemented |
| INV-003 | Cryptography uses reviewed primitives and versioned authenticated envelopes; no fake or placeholder cryptography | crypto infrastructure | Implemented for onboarding initialization with legacy-fixture known-answer evidence; not security-verified; no other workflow exists |
| INV-004 | Storage is zero knowledge and structurally unable to decrypt vault records | storage infrastructure, crypto infrastructure | Implemented for onboarding file/MongoDB storage with live loopback replica-set evidence; exhaustive server-side zero-knowledge scanning incomplete |
| INV-005 | Authentication, validation, corruption, permission, ambiguity, conflict, and unsupported behavior fail closed | all modules | Partially evidenced for onboarding failure/cancellation/conflict/inspection paths; broad feature coverage unverified |
| INV-006 | Authorization is evaluated before decryption, reveal, or child spawn; there is no fake/permissive authorization | policy/grant/execution/application services | Scaffolded/unimplemented |
| INV-007 | Child execution is shell-free, argv-secret-free, bounded, accurately terminated, and never described as sandboxing | process infrastructure, execution module | Scaffolded/unimplemented |
| INV-008 | Audit contains redacted metadata only and honestly exposes bounded retention/incompleteness | activity/audit module | Unimplemented/unverified |
| INV-009 | Terminal-rendered external content is sanitized and machine output is ANSI-free/redacted | `presentation`, `cli` | Foundation primitives implemented/unit-tested; onboarding machine-mode output shape/sanitization covered by black-box tests; broader workflow coverage unverified |
| INV-010 | Protected files use owner-only creation, strict validation, bounded reads, locking/conflict handling, and atomic publication | filesystem/storage/platform infrastructure | Implemented for Unix onboarding artifacts with owner-only modes, flock-based locking, strict destination validation, and atomic publication; non-Unix fails closed; post-remediation-wave gates pending |
| INV-011 | Resource use has explicit input, output, count, depth, size, time, and concurrency bounds | owning feature modules | Foundation partial; onboarding frames/scans/payloads bounded; broad feature evidence unverified |
| INV-012 | Dependencies are explicit, inward, acyclic, and never exposed through a global service locator | architecture/bootstrap | Verified for current module graph by `scripts/check-module-boundaries.py`; ongoing review required |
| INV-013 | Phase 1 code is synchronous-first; no async runtime or hidden executor is introduced without an ADR | architecture/bootstrap | Satisfied under the ADR 0008 narrow exception: business logic stays synchronous, MongoDB uses the official sync facade, Tauri owns its internal runtime at the desktop boundary; ongoing rule |
| INV-014 | Unsupported security behavior returns typed unsupported/unavailable failure rather than success or a bypass | all modules | Implemented for Phase 1 deferred services/routes; future workflow coverage unverified |
| INV-015 | Claims of implementation/verification require observable tests at the real boundary being claimed | verification/engineering process | Process established; onboarding-scope real-boundary evidence exists (macOS-bound, partly raw-probe, pending post-remediation gates); all other evidence remains foundation-level |

## INV-001: secret-material containment

Plaintext portable keys, passphrases, recovery keys, device/session keys,
root/group/vault/item keys, decrypted credential values, and derivatives that
reveal them MUST NOT appear in:

- command-line arguments or argv inspection surfaces;
- shell history, completion scripts, process titles, or ordinary environment
  variables;
- persistent config, cache, temporary files, crash reports, logs, telemetry,
  audit events, or analytics;
- error messages, panic messages, `Debug`/`Display` output, snapshots, test
  fixtures, documentation examples, or assertion output;
- datastore documents, network requests, or backups in plaintext; and
- child argv or unrelated child environments.

Secret types SHOULD use owned zeroizing representations and redacted `Debug`.
This is a hygiene requirement, not a guarantee of complete memory erasure.

## INV-002: protected input only

Secret input MUST use one of these channels:

1. masked interactive prompt;
2. dedicated protected key file validated by the owning file boundary;
3. real native keychain integration after that integration exists and is
   platform-tested; or
4. explicit bounded stdin flow with a documented frame format.

A command MUST reject ambiguous combinations and MUST NOT silently fall back to
a less protected input channel. Cancellation or malformed input is failure, not
success.

## INV-003: real reviewed cryptography only

Production cryptography MUST:

- use reviewed libraries and constructions;
- use operating-system cryptographic randomness for security randomness;
- use versioned authenticated envelopes with context/associated-data binding;
- fail verification before plaintext use;
- avoid deterministic nonces, constant keys, test keys, or key material in
  source; and
- document algorithm, parameter, version, migration, and limitation decisions.

Production cryptography MUST NOT be represented by XOR, base64, hashing alone,
no-op encryption, hard-coded keys, deterministic “randomness,” or a verification
function that always succeeds. The onboarding implementation uses reviewed
XChaCha20-Poly1305/Argon2id/HKDF/HMAC/SHA-256 crates behind narrow ports with
legacy-format known-answer fixture evidence, but that evidence is scoped to
onboarding initialization only and does not make the wider suite complete or
security-verified.

## INV-004: zero-knowledge storage

Storage adapters MUST receive only opaque authenticated ciphertext and minimum
necessary metadata. They MUST NOT receive plaintext credential values, private
plaintext labels intended to be confidential, passphrases, portable/recovery
keys, root/group/vault/item keys, or server-side decryption material.

Zero knowledge is about decryption inability, not storage trustworthiness.
Storage can still observe metadata, delete/withhold/replay ciphertext, or retain
snapshots. Those limitations MUST remain visible in documentation.

## INV-005: fail closed

The system MUST fail closed on:

- authentication or integrity failure;
- malformed, unknown, unsupported, contradictory, or ambiguous input;
- unsafe file type, ownership, permission, link, or path state;
- lock conflict, expected-revision mismatch, transaction ambiguity, or partial
  publication;
- unavailable required platform capability;
- authorization evaluation failure or missing authority;
- cancellation and timeout; and
- resource-bound violation.

Errors MUST NOT reveal plaintext or create an oracle that discloses which part
of an unlock credential was close. Catch-and-ignore handling for security
failures is forbidden.

## INV-006: real authorization before release

Policy/grant/agent authority MUST be evaluated before decryption, reveal, or
child process creation. Evaluation MUST default to denial for unknown,
malformed, expired, exhausted, revoked, contradictory, or unavailable authority.
Deny rules require explicit precedence and must not be bypassed by alternate
interfaces.

There MUST NOT be:

- success-returning authorization stubs;
- permissive fallbacks after state corruption;
- hidden environment/config switches that disable authorization;
- test-only policy engines in production paths; or
- authorization performed after spawn/decrypt/reveal.

No authorization implementation exists yet.

## INV-007: process hygiene without sandbox claims

When implemented, child execution MUST:

- use explicit executable and argument arrays with no shell interpolation;
- refuse secret material in executable or argument fields;
- construct the child environment deliberately and inject only authorized
  values;
- bound and drain stdout/stderr without deadlock;
- redact exact protected byte sequences in supported capture modes and show
  truncation;
- implement explicit timeout/cancellation behavior; and
- propagate exit/termination accurately.

Execution MUST NOT be described as sandboxing. An authorized child can read and
disclose its environment. Descendant processes, platform process APIs, memory,
crash dumps, and transformed output remain residual risks. Executable hash
pinning MUST be documented with its time-of-check/time-of-use limitation unless
a verified platform-specific design actually closes it.

## INV-008: redacted, bounded audit

Audit events MUST contain only metadata required for security review and MUST
NOT contain plaintext secrets or key material. Retention, maximum event size,
maximum count, eviction, and loss behavior MUST be explicit.

A bounded audit ring MUST NOT be represented as complete history or immutable
evidence. Absence of an event is not proof the event did not happen. Audit
integrity claims require implemented authentication plus a clearly described
trust anchor; storage/host deletion and rollback remain limitations.

## INV-009: hostile terminal handling

All externally controlled terminal content MUST be treated as hostile. Before
rendering, Kavrix MUST sanitize ANSI/OSC/control sequences and control terminal
hyperlinks or other active content. Non-interactive machine output MUST remain
ANSI-free and stable only under a documented schema.

Secrets are masked by default. Any explicit reveal flow MUST be separately
guarded, intentionally named as unsafe where appropriate, and documented with
terminal/scrollback/screen-capture risk.

## INV-010: protected file and persistence safety

Protected file operations MUST:

- create files with owner-only permissions from the start rather than relying
  only on umask or chmod-after-create;
- reject unsafe permissions, unexpected types, forbidden links, and ambiguous
  paths;
- bound reads and reject oversized input;
- parse strict versioned formats;
- serialize mutations through locks or exact revisions;
- publish atomically with platform-appropriate synchronization;
- never silently overwrite, repair, or discard authenticated state; and
- fail closed on partial or uncertain publication.

`tempfile` alone is not proof of atomic publication. Platform claims require
real platform tests.

## INV-011: explicit resource bounds

Every attacker-controlled or externally supplied input/output MUST have an
explicit maximum appropriate to its purpose, including bytes, lines, nesting,
items, events, concurrency, time, memory, and frame size where applicable.
Exceeding a bound is a controlled failure. It MUST NOT cause unbounded memory
growth, deadlock, hidden truncation, or success with incomplete data presented
as complete.

## INV-012: architecture and dependency containment

The internal dependency graph MUST match
[../architecture/dependency-graph.md](../architecture/dependency-graph.md) and
remain acyclic. Business modules MUST NOT depend on infrastructure or interface
layers. Application services MUST NOT depend on concrete adapters. Production
modules MUST NOT depend on testkit-only helpers.

Dependencies MUST be constructed explicitly at composition and injected through
constructors. Global containers, service locators, mutable statics, thread-local
lookup, and hidden environment reads are prohibited.

## INV-013: synchronous-first Phase 1

Phase 1 implementation is synchronous by default. The workspace MUST NOT add
`tokio` or another async runtime without a concrete requirement, a superseding
ADR, isolation at the composition boundary, and updated dependency/threat
review. Domain entities and pure policy evaluation MUST remain synchronous even
if a future adapter uses async internally.

## INV-014: no fake security behavior

If a security operation is unavailable, production behavior MUST return a typed
unsupported/unavailable error. It MUST NOT:

- return success for unimplemented encryption/authentication/authorization;
- emit empty or plaintext data as a stand-in;
- use a compile-time, runtime, environment, feature-flag, or debug backdoor;
- weaken validation because a test is inconvenient;
- catch an integrity/permission/corruption error and continue; or
- represent a mock/fake/double as production behavior.

A `TODO` comment does not make a security bypass acceptable.

## INV-015: evidence-bound claims

Implementation status MUST be tied to observable evidence:

- unit tests prove only the units they exercise;
- fake adapters do not prove real filesystem, MongoDB, keychain, clipboard,
  terminal, process, package, migration, or restore behavior;
- one operating system does not prove another;
- a build check does not prove runtime security;
- documentation does not implement a feature; and
- an audit/dependency scan does not prove correct design.

Before a production-readiness claim, the workspace needs reproducible artifacts,
real upgrade/rollback behavior, platform-matrix evidence, supply-chain review,
real integration tests, threat-model reconciliation, and user migration
documentation. None of that release evidence exists now. Onboarding-scope
real-boundary evidence exists but is macOS-bound, partly raw-probe, and pending
final gates after the latest remediation wave; every other area has only
foundation-level compile/test/boundary evidence.

## Required evidence matrix for future implementation

| Security area | Required negative/adversarial evidence before a claim |
| --- | --- |
| Envelopes/crypto | wrong key, ciphertext/tag bit flip, context/AAD swap, version swap, malformed/truncated/oversized input, plaintext canary |
| Passphrase files | wrong passphrase indistinguishability, parameter tampering, unsafe mode/ACL, symlink/type confusion, malformed input |
| Local persistence | concurrent writer, stale revision, lock contention, partial write simulation, corrupted container, unexpected absence/presence |
| Remote datastore | transaction conflict/ambiguity, TLS/policy rejection, wrong database/collection shape, raw-document plaintext canary |
| Policy/grants | default deny, malformed state, expiry, exhaustion, revocation, concurrent final use, deny precedence, evaluation-before-spawn |
| Child execution | argv canary absence, exact environment delivery, transformed-output limitation, output bound kill, timeout, exit/signal mapping |
| Audit | plaintext canary absence, bound eviction honesty, corruption/rollback behavior, concurrent writes |
| Terminal/output | ANSI/OSC/control sanitization, non-TTY ANSI absence, truncation visibility, masked-by-default output |
| Platform | real permission/ACL/process/keychain/terminal behavior on each claimed OS |

This matrix is a minimum direction, not a substitute for feature-specific threat
analysis.

## Feature 10/11 enforced invariants

- Plaintext is never released before AEAD authentication succeeds.
- Owner/share key armor is strict ten-line ASCII/LF, bounded, canonically encoded, database/slot-bound, and owner-only protected.
- Persisted Argon2id parameters outside 64–256 MiB, 3–10 passes, or 4–16 lanes are rejected before derivation.
- Key verification is not file existence: it requires authenticated key unwrap, owner-slot verification, catalog verification, every vault verification, and exact revision-anchor equality.
- Passphrase change is rewrapping only and must never be reported as root-key rotation or revocation of existing copies.
- Share-key bootstrap may create a missing anchor only when canonical bootstrap metadata exactly equals fully authenticated observed state; first successful use consumes bootstrap material.
- Existing invalid anchors are never overwritten by bootstrap material.
- Mutations that commit storage but fail anchor publication invalidate the runtime context and report ambiguity rather than silently continuing.
- Security/key IPC and CLI output never contains passphrases, portable keys, root keys, derived keys, decrypted credentials, or MongoDB URIs.
