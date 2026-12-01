# Authorization model

Authorization decides whether a credential/field may be revealed, copied, injected, or used in an operation. It is evaluated in one shared evaluator before decryption/reveal/spawn and is independent of interface.

## Inputs

Credential/field stable identity, operation kind, executable identity/hash, exact argv, working directory, environment mapping, time, policy state, grant state, confirmation state, vault required-policy mode, project config, agent/broker session, and fresh storage revision.

## Decision rules

Explicit deny wins. Expired/revoked/exhausted/malformed/ambiguous authority denies. Required-policy mode cannot be bypassed by project suppression flags. Grants are consumed atomically only according to documented execution semantics. Rename/move must not broaden access.

## Outputs

Typed allow/deny with reasons, applicable policy/grant IDs, constraints, confirmation requirement, and redacted audit metadata. Decisions are never represented by plaintext release.

## Evidence requirements

Regression tests cover deny precedence, field-level restrictions, exact argv, hash mismatch, cwd, TTL, use exhaustion, concurrency, live revocation, required mode, deleted targets, imported inactive candidates, and interface equivalence.
