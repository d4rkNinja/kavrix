> **Architecture-status correction:** Kavrix is now a single-package modular monolith. Crate/workspace names elsewhere in this document are historical ownership shorthand; use the module boundaries in ADR 0005. Current implementation is a development-preview foundation, not a production implementation.

# Threat model

**Status:** Phase 1 target threat model, 2026-12-01. This document defines the
security problems the Rust architecture must address and the claims it must not
make. It is not evidence that the controls are implemented.

## Implementation reality

The current repository contains a Rust Phase 1 modular-monolith foundation with a real onboarding-scoped cryptographic/container implementation, protected filesystem/locking adapters, file/MongoDB storage adapters, CLI onboarding, and a development-context desktop onboarding shell. Most other security workflows deliberately fail closed as unimplemented, and there is still no policy engine, grant mechanism, audit log, agent broker, child runner, keychain integration, backup/restore workflow, migration workflow, interactive TUI, production desktop package, or release artifact. Onboarding evidence remains macOS/local/development-context bound. Therefore the controls described here remain **required design controls**, not delivered production protection.

Do not use this workspace for real secrets. Do not copy forward claims from the
removed Node.js/TypeScript implementation: its documentation is useful historical
risk analysis, but it is not evidence for the Rust tree.

## Assets

The design protects or handles these asset classes:

1. credential names, values, notes, metadata, history, and structured records;
2. private vault/database labels and routing metadata where confidentiality is
   intended;
3. passphrases and protected-input frames;
4. portable owner/share keys, recovery keys, device/session keys, root keys,
   group keys, vault keys, item keys, and wrapped-key material;
5. authenticated vault/database ciphertext and revision state;
6. authorization policy, grants, denials, confirmation requirements, and agent
   permissions;
7. audit metadata and security-relevant operational evidence;
8. configuration that controls routing or security behavior;
9. child-process environment contents after explicit release; and
10. the integrity and availability of protected local files and backups.

Onboarding-scope assets (passphrases, owner/recovery keys, protected initialization artifacts, registry) now have real Rust workflow representation; most other asset types still have no real Rust workflow representation.

## Trust roles and adversaries

### Operator

The operator is the person or automation legitimately unlocking Kavrix. Operators
can make mistakes, be phished, choose weak passphrases, or run commands in a
compromised environment. The design should reduce accidental exposure but cannot
make unsafe use safe.

### Storage observer or operator

A local-file observer, backup observer, database administrator, or database
service may see stored bytes and access timing. Depending on their access they
may copy, delete, corrupt, replay, withhold, or retain ciphertext and metadata.
The target design assumes they do not possess unlock keys and must not receive
plaintext or key material.

### Network adversary

If a remote datastore is implemented later, a network adversary may attempt to
intercept, alter, or redirect traffic. Remote transport policy must be explicit
and validated before any remote datastore claim. There is currently no network
adapter or TLS behavior.

### Malicious or compromised child process

A child process authorized to receive a secret can read its own environment and
may print, transform, store, or exfiltrate it. It may also spawn descendants,
use the network, consume resources, or emit terminal control sequences. Kavrix
execution controls are process hygiene and authorization, not sandboxing.

### Malicious agent

An AI agent or automation client may attempt prompt injection, confused-deputy
use, unauthorized credential access, output manipulation, or request flooding.
The target broker model mediates each request and keeps credential material out
of the agent, but no broker exists yet.

### Same-user malware or privileged host attacker

A process running as the same user, an administrator, a debugger, or a kernel-
level attacker may inspect memory, files, key input, terminal output, clipboard,
process state, swap, crash dumps, or child environments subject to OS semantics.
This adversary is largely outside Kavrix's protection claims, especially after
unlock. File permissions and encryption at rest do not protect against an
attacker who controls the unlocked execution context.

### Supply-chain adversary

A dependency, build tool, compromised artifact, or malicious contribution may
attempt to exfiltrate secrets or weaken enforcement. Exact dependency versions,
workspace lint policy, review, cargo-deny configuration, and tests are partial
controls, not proof of supply-chain safety.

## Security objectives

When implemented, the architecture is intended to provide these properties:

1. **Zero-knowledge storage:** storage adapters receive only opaque,
   authenticated ciphertext and minimum necessary metadata. They never receive
   passphrases, portable/recovery keys, root keys, item keys, or plaintext
   credential data.
2. **Authorization before release:** policy/grant/agent decisions occur before
   decryption, reveal, or child spawn and fail closed on uncertainty.
3. **Authenticated persistence:** ciphertext and security state are versioned,
   bound to their context, and authenticated before use. Unknown or malformed
   versions fail closed.
4. **Minimum deliberate disclosure:** only explicitly selected secrets are
   decrypted, only for the authorized target, and never through ordinary argv,
   logs, audit records, temporary files, or unprotected config.
5. **Accidental-disclosure reduction:** terminal output is sanitized and masked;
   machine output is redacted by default; input channels are constrained.
6. **Integrity-aware failure:** corruption, rollback indications, conflicts,
   permission violations, ambiguity, and partial publication fail closed rather
   than silently repairing or overwriting.
7. **Bounded resource use:** attacker-controlled input, output, event counts,
   nesting, and concurrency have explicit limits.
8. **Honest audit metadata:** security events may be recorded without plaintext,
   while retention and tamper/availability limits remain explicit.

These are objectives, not current guarantees.

## Target controls by threat

| Threat | Required design response | Current status |
| --- | --- | --- |
| Ciphertext stored in local file or future remote datastore | Versioned authenticated encryption under reviewed primitives; keys never cross storage boundary | Not implemented; no AEAD/KDF/envelope dependencies or format |
| Passphrase brute force/offline attack | Reviewed password-KDF with calibrated memory/time cost and bounded serialized parameters | Not implemented; no password KDF selected in the Rust workspace |
| Envelope transplantation or context confusion | Versioned associated data binding entity, purpose, scope, revision, and format | Not implemented |
| Ciphertext tampering or malformed files | Authentication before use, strict bounded parsing, fail-closed errors | Not implemented |
| Rollback, fork, or stale writer | Exact revisions, compare-and-swap/transactional publication, and where designed authenticated local anchors | Not implemented; no rollback protection exists |
| Secret leakage through argv/logs/audit/errors/output | Secret input restrictions, redacted types, output sanitization, canary tests | Not implemented |
| Terminal control injection | ANSI/OSC/control sanitization for all external content | Not implemented |
| Unsafe file permissions/links/races | Owner-only creation, permission validation, link/type rejection, locking, bounded reads, atomic publication | Not implemented |
| Concurrent mutation conflict | Serialized mutation or exact expected revision; conflict is failure, not overwrite | Not implemented |
| Unauthorized secret execution | Default-deny policy/grant evaluation before spawn; no fake authorization | Not implemented |
| Agent confused deputy | Explicit per-request authorization, scoped tokens, bounded protocol, no credential material in agent | Not implemented |
| Child output secret disclosure | Bounded capture and exact-secret redaction where capture mode is implemented; visible truncation | Not implemented; transformations cannot be redacted even in target design |
| Resource exhaustion | Explicit input/output/count/depth/concurrency/time bounds | Not implemented |
| Dependency/supply-chain compromise | Exact versions, lockfile, cargo-deny policy, focused review, reproducible build evidence before release | No lockfile or build evidence exists |
| Memory disclosure after use | Owned secret types zeroize best effort | Not implemented and never a complete host-compromise defense |

## Important non-claims

The following limitations are part of the security contract. Documentation,
reviews, and release notes must repeat them whenever the related feature is
discussed.

### 1. No production readiness

This workspace is not production ready. It is not even feature complete enough
for experimental secret storage at this baseline. There is no independent
security audit, no implemented cryptographic suite, no verified upgrade or
rollback path, no reproducible artifact evidence, and no platform matrix.

### 2. No protection against a privileged or compromised unlocked host

Kavrix cannot protect secrets from administrators, same-user malware,
keyloggers, memory inspection, debugger attachment, screen/terminal capture,
clipboard capture, swap, crash dumps, or malicious kernel/system components.
Encryption at rest does not protect plaintext while it is intentionally unlocked
and used.

Rust `zeroize` can clear memory owned by Kavrix on a best-effort basis. It cannot
erase copies already propagated to allocator reuse, OS buffers, terminal
scrollback, child processes, crash reports, swap, or language/runtime internals.
Do not claim guaranteed memory erasure.

### 3. Child execution is not sandboxing

Even when the process infrastructure and execution module are implemented, execution controls must not be
described as a sandbox. An authorized child can read the environment it was
given and disclose or transform those values. It can use its own permissions,
network access, files, and child processes. Output redaction can recognize only
exact protected byte sequences in captured output; it cannot recognize every
encoding, transformation, screenshot, copy, or network exfiltration.

Terminating a direct child does not necessarily terminate descendants it already
created. OS process behavior differs by platform. POSIX signal evidence is not
Windows evidence and vice versa.

### 4. No revocation of copied share material

A copied protected key, copied encrypted database snapshot, copied backup, or
copied plaintext export remains under the control of whoever possesses it.
Changing local state cannot erase or revoke copies already distributed. Any
future sharing design must treat copied local material as non-revocable unless a
real, tested key-rotation/envelope mechanism makes the copied material useless
for future ciphertext—and even then it cannot erase plaintext already obtained.

At this baseline no sharing, sharing revocation, per-vault roles, recipient
discovery, ownership transfer, or VRK rotation exists.

### 5. Audit is bounded and incomplete evidence

Audit output must never include plaintext secrets. It also must not be described
as a complete, immutable, or compliance-grade ledger. A bounded audit ring or
size-limited log can evict old events. Host or datastore attackers can delete,
corrupt, withhold, or roll back local audit state subject to the integrity
mechanisms actually implemented. Audit absence is not proof that an operation
did not occur, and audit presence is evidence only within the trust and
integrity assumptions of the host and storage.

No audit implementation or retention bound currently exists.

### 6. Executable hash pinning has a TOCTOU gap

Hashing an executable and later spawning it is a time-of-check/time-of-use
pattern. A same-user attacker may replace or alter the file between hash
calculation and exec. Pinning can also fail to constrain interpreters, scripts,
dynamic libraries, configuration files, plugins, and network behavior reached
by the executable.

Unless a future implementation uses a real platform-appropriate open-then-exec
or equivalent descriptor-based design and proves it on that platform, executable
pinning must be documented as a narrowing/hygiene control, not a complete binding
of the reviewed bytes to the executed process.

### 7. No verified cryptographic assurance

The workspace now contains a real onboarding-scoped cryptographic implementation — reviewed XChaCha20-Poly1305/Argon2id/HKDF/HMAC/SHA-256 constructions, versioned authenticated envelopes, owner/database/vault key hierarchy, and revision anchors — with legacy-format known-answer fixture evidence for the onboarding artifact family. It is not independently reviewed or security-verified, the latest remediation wave has no post-change gate evidence, and no cryptographic workflow exists outside onboarding initialization. No authenticated audit/state envelope exists. Passing unit tests are not a substitute for independent cryptographic review.

### 8. No storage availability or metadata invisibility

Encryption does not hide all metadata. Observers may infer sizes, revisions,
timestamps, opaque identifiers, access timing, routing relationships, and
failure patterns. Storage operators can delete, corrupt, withhold, or retain
ciphertext. Integrity checks can detect some tampering when keys/anchors are
available, but they cannot force storage to remain available or current.

### 9. No rollback protection yet

Rollback/fork protection requires exact revision handling plus an authentic
local or otherwise trusted reference. Neither exists. If implemented later, it
will still depend on the survival and integrity of that trusted reference and
cannot reconstruct deleted ciphertext.

### 10. No vendor recovery or escrow

The target design has no Kavrix-operated key escrow or account reset. Losing
all required owner/recovery material may make data permanently unavailable.
Any future recovery feature must be precise about what it does not recover and
must not silently resurrect temporary authority.

## Conditional MongoDB boundary

MongoDB is not implemented in the Rust foundation and no MongoDB driver is present. If it is added,
these are mandatory design constraints, not optional enhancements:

- MongoDB must remain zero knowledge and structurally unable to decrypt vault
  records;
- multi-document writes that require atomicity must use real transaction-capable
  topology and integration tests;
- remote transport/TLS policy must be explicit and validated;
- failures, ambiguous transaction outcomes, and partial visibility must fail
  closed without false success claims; and
- metadata visibility, deletion, withholding, snapshot retention, and rollback
  attempts remain residual threats.

A unit double is not evidence for live MongoDB transactional behavior.

## Conditional agent boundary

No agent broker exists. If one is implemented, it must not hand credential
material to the agent. It must authenticate and authorize each request, scope
tokens to the minimum necessary session/use, enforce resource bounds, isolate
concurrent output, always produce an explicit terminal outcome for denied or
failed requests, and scrub audit/output of plaintext. These properties are
design requirements until independently tested.

## Assumptions

The design assumes:

- the operator controls installation and initial configuration;
- the host is not already compromised at the time protected input is entered,
  while acknowledging this cannot be guaranteed;
- the OS provides correct process, file, permission, randomness, and time
  primitives within documented platform limits;
- cryptographic libraries, once selected, are used correctly and kept updated;
- passphrases have meaningful entropy because no KDF can fix a trivially weak
  secret;
- operators protect backups, exports, copied keys, and recovery material; and
- users understand that scoped execution is deliberate release, not containment.

## Evidence expectations

Before a control can be documented as implemented or verified, evidence must be
specific:

| Claim type | Minimum evidence direction |
| --- | --- |
| Encryption/envelope correctness | Round-trip, tampering, wrong-key, wrong-context/AAD, malformed/version-swap, and plaintext-canary tests |
| Protected files | Real mode/ACL/type/link/permission tests on each claimed platform |
| Atomic publication/locking | Conflict, interruption, partial-failure, concurrent-writer, and recovery-state tests |
| Execution | Real child-process tests for argv absence, environment delivery, output bounds/redaction, timeout, exit/signal propagation |
| Policy/grants | Default-deny, malformed state, expiry, exhaustion, revocation, concurrency, and authorization-before-spawn tests |
| MongoDB | Live disposable transaction-capable integration test; never substitute a double |
| Packaging | Build, install, staged activation, upgrade/rollback, and smoke tests from the actual artifact |
| Platform support | Tests run on that exact operating system and architecture class |

Until then the correct status words are **planned**, **in progress**, **blocked**,
or **unverified**—never “secure,” “production grade,” or “complete.”

## Feature 10/11 key-management boundary update

Protected owner/share key files defend confidentiality and integrity of encrypted data when the host is not compromised and when attackers obtain only ciphertext, database files, or key-file bytes. Revision anchors add local monotonicity evidence against rollback and same-revision fork substitution for the protected profile context. They are not a distributed consensus mechanism and do not make MongoDB or file storage transactional with anchor publication.

Documented limitations remain: same-user malware, privileged/admin access, process memory inspection, keyloggers, clipboard/screen capture, swap and crash artifacts, compromised webviews, malicious authorized processes, previously copied ciphertext, and previously copied protected keys. Copying a protected owner key copies equivalent whole-database authority; passphrase rewrap does not revoke old copies or rotate root keys. A share key grants whole-database access to the matching encrypted snapshot and is not fine-grained collaboration.

Malformed key files and envelopes are resource-bounded before expensive derivation, but a passphrase attempt is intentionally expensive by design. Cancellation of Argon2id is not exposed as a security control; desktop execution is isolated from the UI thread instead.
