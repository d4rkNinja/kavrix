# Rule 00 — Source of truth

**Status:** binding engineering rule  
**Applies to:** every human contributor and every AI engineering agent

## 1. Authority order

When documents disagree, apply this order exactly:

1. **Approved product requirements** — the product vision, product principles, product scope, terminology, and explicitly approved feature decisions.
2. **Security invariants and threat model** — `docs/security/security-invariants.md`, `docs/security/threat-model.md`, `docs/security/trust-boundaries.md`, and feature-specific security requirements.
3. **Approved architectural decisions** — accepted ADRs in `docs/adr/` plus the architecture rules.
4. **Feature specifications** — `docs/features/*.md` and the feature registry in `docs/product/feature-catalog.md`.
5. **Application contracts** — `docs/contracts/application-operations.md`, request/response types, validation, transaction, and error contracts.
6. **Interface contracts** — CLI, desktop IPC, TUI, output, exit-code, and event contracts.
7. **Engineering rules** — this `rules/` directory, `AGENTS.md`, skills, pipelines, and testing/release rules.
8. **Implementation** — code, tests, schemas, fixtures, scripts, and runtime behavior.

Lower layers never override higher layers. Implementation can expose that a document is wrong, but the correction must be made explicitly in the appropriate higher-level document before dependent work continues.

## 2. Security conflict rule

If a product requirement conflicts with a mandatory security invariant, stop at that boundary. Do not implement a weakening interpretation, hide the conflict in code, or use a temporary permissive path. Record the conflict in the feature specification and, when architectural, in an ADR or the unresolved-decision register. Work may continue only after an explicit approved decision preserves the invariant or narrows the product requirement.

## 3. Evidence rule

Implementation is evidence only for what it actually does. Legacy implementation is evidence for legacy behavior, not for the Rust implementation. Documentation is not implementation. A passing compile is not a security verification. A mock is not platform evidence. A test on one operating system is not evidence on another.

Every feature status claim must be evidence-bound and must identify the interface and implementation generation it describes:

- legacy shipped / legacy internal / legacy documented-only;
- Rust scaffolded / Rust implemented / Rust verified;
- planned enhancement / deferred / deprecated / blocked.

## 4. Feature registry

Every significant product capability has a stable identifier in `docs/product/feature-catalog.md`, using families such as:

```text
KAV-CRED-001
KAV-VAULT-001
KAV-STOR-001
KAV-CRYPTO-001
KAV-KEY-001
KAV-REC-001
KAV-POLICY-001
KAV-GRANT-001
KAV-EXEC-001
KAV-AGENT-001
KAV-SESS-001
KAV-ACT-001
KAV-DATA-001
KAV-DEV-001
KAV-SYS-001
KAV-UI-001
```

Identifiers are permanent. Do not reuse an identifier for a different capability. If a feature is split, keep the original identifier for the original requirement and allocate new identifiers for the split parts.

## 5. Status vocabulary

Use exactly these lifecycle statuses:

- **Existing** — exists in the pinned legacy implementation or current Rust implementation; the scope column must say which.
- **Planned** — approved product direction but not yet implemented.
- **In progress** — active implementation work has begun.
- **Implemented** — code path exists end to end for its declared interface(s), but required verification is incomplete.
- **Verified** — implementation plus required positive, negative, security, compatibility, and platform evidence exists.
- **Deprecated** — still present only for compatibility and scheduled for removal or replacement.
- **Blocked** — cannot proceed because a dependency, decision, or evidence requirement is unresolved.

Never mark a security feature **Verified** merely because it compiles, parses, or passes a happy-path unit test.

## 6. Change control

A change to approved requirements, security invariants, architecture, contracts, or compatibility behavior must update the owning document in the same change. Large or irreversible decisions require an ADR. Compatibility deviations require entries in both `docs/migration/command-compatibility.md` and `docs/migration/data-compatibility.md` when they affect users or stored data.

## 7. Current unresolved authority conflicts

The following are deliberately unresolved and must not be silently decided by implementation convenience:

1. Exact Tauri project layout versus the current root-package layout (ADR 0006).
2. Whether one Windows executable can fully satisfy CLI console behavior and desktop GUI expectations without compromise (ADR 0006 spike).
3. Scope of the future React/TypeScript frontend tooling exception under the current branch rule prohibiting TypeScript application code (ADR 0006).
4. Stable-ID execution reference syntax for the simplified credential model while preserving legacy `field:` references.
5. Whether `--session` becomes uniformly available or exactly matches legacy coverage.
6. Native update/distribution channel replacing npm self-update.
7. Treatment of the legacy write-only `config.toml` onboarding artifact.

Implementation must not treat these as accidental omissions.
