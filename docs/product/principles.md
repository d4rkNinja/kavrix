# Product principles

## 1. Controlled use is the differentiator

Kavrix exists to control how applications, processes, and AI agents use credentials. Vault storage is necessary infrastructure, not the whole product.

## 2. Progressive disclosure

Beginners see vaults, credentials, folders, fields, policies, grants, agents, sessions, activity, backup, and recovery in plain language. Advanced storage profiles, key files, MongoDB topology, authorization-state sidecars, rollback anchors, and encrypted record internals remain available but not mandatory.

## 3. One operation, one implementation

Every business operation has exactly one owning application service. CLI, TUI, and desktop adapters may differ in interaction but never in validation, authorization, transaction behavior, cryptography, or audit outcomes.

## 4. Names are labels, identities are security bindings

Credential and field display names may change. Policies, grants, canonical references, and history must bind stable identities wherever possible. Rename or move must not invalidate, broaden, or bypass restrictions.

## 5. Secure defaults without user hostility

New vaults should use documented secure defaults. Required-policy injection should be evaluated as the default for new vaults, paired with guided policy creation. Existing vault enforcement settings must not be silently changed during migration.

## 6. Local control and explicit trust

Users choose local files or their own MongoDB deployment. Storage is zero knowledge. The host, terminal, child process, webview, agent, and supply chain are separate trust boundaries.

## 7. Fail closed and explain safely

Malformed input, ambiguity, corruption, authorization uncertainty, conflicts, cancellation, and unsupported behavior fail closed. Error messages guide the operator without leaking secrets or creating oracles.

## 8. Evidence over enthusiasm

Implementation status, compatibility, platform support, and security claims are evidence-bound. Documentation distinguishes implemented, verified, planned, deferred, scaffolded, internal-only, and deprecated behavior.
