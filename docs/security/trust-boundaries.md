> **Architecture-status correction:** Kavrix is now a single-package modular monolith. Crate/workspace names elsewhere in this document are historical ownership shorthand; use the module boundaries in ADR 0005. Current implementation is a development-preview foundation, not a production implementation.

# Trust boundaries

**Status:** Phase 1 boundary model, updated for the current Rust foundation.
These boundaries are binding for implementation. The foundation enforces
command parsing, typed error, redaction, validation, and module-boundary
behavior, and the KAV-ONB-001 onboarding workflow now implements real
secret-bearing crossings for terminal/webview input, protected local files,
and the zero-knowledge MongoDB datastore — macOS-bound and not yet
security-verified. No keychain, process execution, broker, session, audit, or
packaged-desktop boundary is implemented, and no other secret-bearing workflow
exists.

## Trust domains

```text
TB-0  Operator and physical/terminal environment
TB-1  Kavrix process: CLI/TUI/application/domain/policy
TB-2  Kavrix security capabilities: crypto/process/platform adapters
TB-3  Local operating system, filesystem, keychain, clipboard, memory
TB-4  Protected local persistence and backups
TB-5  Optional remote/zero-knowledge datastore (implemented for onboarding MongoDB storage only)
TB-6  Child processes and applications receiving authorized secrets
TB-7  AI agents/automation clients (future broker clients)
TB-8  Supply chain, build environment, package/distribution channel
```

A boundary crossing does not become safe merely because both sides are part of
the repository. Every crossing defines what may cross, what must never cross,
and what failure means.

## Secret-material classification

The following are secret material:

- passphrases and protected-input frames;
- portable owner/share keys and recovery keys;
- device/session keys or tokens;
- root, group, vault, item, wrapping, and recovery keys;
- decrypted credential values and sensitive decrypted notes/fields; and
- temporary derivatives that can reveal or reconstruct those values.

Ciphertext is not automatically public. Treat it as protected data even though
it may cross storage boundaries. Public routing configuration must still be
validated because it can influence security behavior.

## Boundary matrix

| Boundary | May cross when implemented | Must never cross | Required failure posture | Current evidence |
| --- | --- | --- | --- | --- |
| Operator/terminal ↔ CLI/TUI | Commands, non-secret options, masked secret input, documented stdin frames, sanitized output | Secret values in ordinary argv/options, shell history, unmasked prompt echo, terminal control injection | Reject ambiguous input; sanitize output; cancellation is not success | None |
| CLI/TUI ↔ application | Typed requests/outcomes and explicitly injected use cases | Adapter handles, global service lookups, secret material in debug/log output | Interface validation errors; no direct side effects in commands | None |
| Application ↔ domain/policy/agent/audit | Domain values, evaluation inputs, authorization decisions, redacted audit metadata | Plaintext secrets in policy/audit models or printable types | Default deny; malformed state fails closed | None |
| Application ↔ crypto | Opaque keys/envelopes through narrow reviewed APIs | invented primitives, constant keys, deterministic nonces, plaintext persistence | Authentication/integrity failure before use | None |
| Application/storage ↔ filesystem | Bounded validated ciphertext/config/protected files through safe paths and permissions | plaintext credential files, unsafe permissions, symlinks/unknown types where forbidden, unbounded reads | Permission/type/corruption/conflict failure; atomic or no publication | None |
| Kavrix ↔ remote datastore | Opaque authenticated records and minimum metadata | passphrases, keys, plaintext credential data, decryptable server-side fields | Transport/authentication/transaction ambiguity fails closed | None in the Rust foundation; no adapter exists |
| Kavrix ↔ child process | Explicit executable/argv, only authorized environment values, bounded/sanitized captured output | secrets in argv, parent-wide secret environment, unbounded capture, shell interpolation | Denial before spawn; accurate exit/termination; output-limit failure | None |
| Agent ↔ broker | Versioned authenticated requests and explicit outcomes | credential material to the agent, ambient authority, unbounded frames/concurrency | Deny unknown/malformed/expired authority; explicit denial outcome | None in the Rust foundation; no broker exists |
| Kavrix build ↔ supply chain | Reviewed pinned dependencies and reproducible artifacts when available | unreviewed runtime dependency, unauthenticated artifact mutation, leaked credentials in packages | Fail release gate; do not publish | Foundation lockfile/dependency gates exist; no release artifact evidence |

## Detailed boundaries

### TB-0/TB-1: operator and terminal to Kavrix

The terminal is hostile input and output. Credential names, child output,
errors, filenames, datastore-derived labels, and agent-provided text can contain
control sequences. Kavrix must sanitize ANSI/OSC/control sequences before
rendering and must not emit terminal control in non-interactive machine output.

Secret input is limited to masked prompts, dedicated protected key files, real
native keychain integrations, or explicit bounded stdin flows. Plaintext secret
material is forbidden in positional arguments, ordinary flags, process titles,
shell completions, config files, telemetry, logs, test fixtures, or documentation
examples.

A terminal is also a disclosure surface. Masking input does not protect against
keyloggers, compromised terminal emulators, screen recording, accessibility
tools, or scrollback after an explicit reveal.

### TB-1: interface to application

The CLI/TUI layer is an interface adapter. It may parse syntax, validate
interface representation, map typed requests, invoke use cases, and render
outcomes. It may not open persistence, evaluate policy itself, spawn children,
or reimplement domain validation.

Only typed requests/outcomes should cross this boundary. Adapter-specific
objects such as file handles, driver clients, process objects, or JSON values
must not become application contracts merely because they are convenient.

### TB-1 internal: domain, policy, agent, and audit

Domain and policy evaluation require complete, explicit inputs. Hidden clock,
filesystem, environment, executable, or network access inside evaluators makes
authorization untestable and can conceal time-of-check/time-of-use behavior.
Supply those facts at the application boundary.

Audit events cross only as redacted metadata. A credential identifier may still
be sensitive in context; minimize and document what is retained. Event boundedness
must be explicit. Audit absence is not evidence of absence.

### TB-2: application to crypto

Cryptographic APIs must minimize the ability to misuse them. Keys and plaintext
should be owned by redacted/zeroed types where feasible. Envelopes must carry
version and context binding. Verification happens before plaintext use.

The current workspace has no complete crypto implementation. The `zeroize`
dependency and foundation secret containers do not constitute authenticated
encryption, password-based key derivation, OS secure randomness integration,
or key wrapping. Any temporary success-returning encryption or
verification path is a critical defect, not a placeholder.

### TB-3: Kavrix to operating system

The OS supplies randomness, clocks, file metadata, permissions/ACLs, process
execution, keychain/clipboard facilities, and memory protection primitives.
These are trusted to the extent documented, but the host is not a universal
trust anchor. Same-user and privileged attackers can subvert many of these
mechanisms.

Platform behavior must be explicit. If owner-only permissions, symlink
detection, ACLs, process groups, keychain accessibility, or terminal modes cannot
be enforced correctly on a platform, the operation must fail closed or be
documented as unsupported. Do not silently skip the enforcement.

### TB-4: Kavrix to protected local persistence

Protected files and local containers must be treated as untrusted input every
time they are read, even if Kavrix wrote them previously. Requirements include:

- strict versioned bounded parsing;
- authentication before use where integrity is required;
- ownership/permission/type/link validation;
- lock or compare-and-swap conflict handling;
- atomic publication appropriate to the platform;
- no silent overwrite or repair; and
- failure on ambiguity, corruption, or unexpected absence/presence.

File permissions reduce exposure to other ordinary users. They do not stop the
same user, administrators, or malware running in the user's session.

### TB-5: Kavrix to remote datastore

There is no remote datastore adapter in the Rust foundation. The following is a conditional boundary
for any future implementation:

- plaintext and keys never cross;
- ciphertext remains opaque and authenticated;
- transport policy is explicit and validated;
- transaction requirements are tested against a real disposable deployment;
- ambiguous commit outcomes are never reported as definite success;
- metadata minimization is documented honestly; and
- deletion, withholding, snapshot retention, and traffic analysis remain
  residual risks.

MongoDB must be a zero-knowledge storage layer, not a trusted authorization or
decryption service.

### TB-6: Kavrix to child process

A child process is outside Kavrix's control once spawned. The execution design
may reduce accidental leakage by:

- using explicit executable paths and argument arrays with no shell;
- refusing secret material in executable or argument fields;
- constructing a minimal child environment with explicit inheritance rules;
- injecting only authorized secrets into that child;
- bounding and draining output without deadlock;
- redacting exact protected byte sequences in supported capture modes;
- enforcing timeouts and reporting termination accurately.

These controls do not prevent deliberate disclosure by the child. They do not
sandbox the child, constrain descendants reliably, or make executable pinning a
complete time-of-check/time-of-use-safe binding.

### TB-7: agent to future broker

No broker exists in the Rust foundation. The target boundary is that an agent receives at most a local
broker endpoint and scoped session authority, never credential material. Every
operation request is independently authorized. Protocol frames are versioned,
bounded, authenticated as appropriate, and terminated by explicit outcomes.

The broker cannot prevent a malicious authorized child from abusing secrets it
legitimately receives. It also cannot protect against a compromised host that
observes broker traffic, memory, terminal output, or child environments.

### TB-8: supply chain and release artifacts

The supply chain crosses into the process before any runtime boundary can help.
Controls include exact versions, lockfile review, dependency license/advisory
checks, minimal dependency selection, source review, protected CI credentials,
artifact hashes, and platform-specific smoke evidence. None is currently
complete.

A successful compile is not provenance. A package artifact must not include
real secrets, realistic private keys, protected vault fixtures, local user
state, caches, environment files, or secret-bearing logs. No publication is
authorized by this architecture documentation.

## Boundary-crossing checklist for implementation reviews

For every new feature, write down:

1. which trust boundaries it crosses;
2. every secret or security decision crossing them;
3. the exact type/schema/version/bound of the crossing data;
4. whether the receiver can decrypt, spoof, replay, persist, or redistribute it;
5. what happens on malformed input, corruption, conflict, cancellation, and
   partial completion;
6. how output is redacted/sanitized;
7. which real integration test proves the boundary; and
8. which limitations remain even when tests pass.

If those answers are absent, the feature is not ready for a security claim.
