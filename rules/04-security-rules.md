# Rule 04 — Security rules

The normative invariant register is `docs/security/security-invariants.md`. This rule file is the short operational checklist; it does not replace that register.

## Secret containment

Never persist, transmit, log, render by default, or place in process arguments:

- plaintext portable keys, passphrases, recovery keys, device/session material;
- root/group/vault/item/wrapping keys;
- broker tokens or session tokens;
- decrypted credential values or sensitive notes/fields;
- derivatives that can reconstruct those values.

Use explicit zeroizing types where possible and document residual copies made by operating systems, keychains, terminals, allocators, crash artifacts, swap, child processes, and webviews.

## Input and output

- Secret input is limited to masked prompts, protected key files, native keychains, or documented bounded stdin frames.
- Terminal output is hostile. Sanitize ANSI/OSC/C0/DEL/C1 control content and mask sensitive values by default.
- JSON output must be schema-stable, compact, redacted, and control-safe.
- Error behavior must fail closed and must not create authentication or validation oracles.

## Cryptography and storage

- Use reviewed cryptographic libraries and versioned authenticated envelopes.
- Never invent cryptographic primitives or add fake/placeholder cryptography.
- Preserve legacy byte compatibility unless a formally specified migration changes it.
- MongoDB is zero-knowledge storage and must be structurally unable to decrypt records.
- Protected files require owner-only creation/permissions, strict validation, bounded reads, conflict handling, and atomic publication.

## Authorization and execution

- Authorization precedes decryption, reveal, injection, and child spawn.
- Explicit deny rules take precedence.
- Expired, revoked, exhausted, malformed, ambiguous, or unavailable authority denies.
- Process execution is process hygiene, not sandboxing. Use argv arrays; never invoke a shell for secret-bearing execution.
- Do not claim protection against privileged/same-user host compromise, keyloggers, memory inspection, screen/clipboard capture, or malicious authorized children.

## Evidence

Security claims require real boundary evidence. Mocks do not prove MongoDB transactions, native keychains, Windows ACLs, process behavior, terminals, packaging, migration, or restore behavior.
