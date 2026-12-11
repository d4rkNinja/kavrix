# Legacy inventory and audit baseline

**Status:** authoritative migration evidence index  
**Legacy source:** git branch `main`, commit `b98c9fc0bcb084c989eb44befbc62b19bc838302`, published as npm `kavrix@0.3.4`  
**Current Rust source:** branch `main-rust`, Phase 1 foundation scaffold  
**Date of audit:** 2026-12-01

This document is the index and audit summary for the legacy implementation. It does not replace the byte-level command and format inventories; it identifies where the evidence lives, what was verified during the audit, what is implemented, what is internal-only, and what must not be copied blindly.

## 1. Evidence sources inspected

### Legacy implementation

- CLI registration and command families: `apps/cli/src/cli-registration.ts`, `local-vault-cli.ts`, `database-commands.ts`, `structured-vault-commands.ts`, `credential-history-commands.ts`, `vault-transfer-commands.ts`, `backup-command.ts`, `import-env-command.ts`, `tui-command.ts`, `self-update.ts`, `stdin-frames.ts`, `execution/register.ts`.
- Execution, policy, grant, project, agent, and broker implementation: `apps/cli/src/execution/*`.
- Schemas: `packages/schemas/src/*`, especially `database-container.ts`, `structured-vault.ts`, `payloads.ts`, `fields.ts`, `templates.ts`, `policy.ts`, `database-backup-archive.ts`, `vault-export-archive.ts`, `local-vault.ts`, `session-unlock.ts`.
- Cryptography: `packages/crypto/src/*`, especially `aead.ts`, `keys.ts`, `key-file.ts`, `database-crypto.ts`, `backup-envelope.ts`, `vault-export-envelope.ts`, `session-unlock.ts`, `state-envelope.ts`.
- Protected files and anchors: `packages/key-files/src/*`.
- Storage: `packages/storage/src/file-*`, `mongo-*`.
- Process execution: `packages/runner/src/*`.
- TUI: `packages/tui/src/*`.
- Legacy product/security docs: `docs/features.md`, `data-model.md`, `cryptography.md`, `firewall-workflows.md`, `agent-guide.md`, `backup-and-recovery.md`, `local-database.md`, `threat-model.md`, `security-testing.md`, `cli-reference.md`, release notes through 0.3.4.
- Tests and acceptance harnesses: `apps/cli/test`, package test directories, `acceptance/pre-ci/*`.

### Current Rust implementation

- `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `deny.toml`.
- `src/main.rs`, `src/lib.rs`, `src/bootstrap.rs`.
- `src/cli/*`, `src/commands/*`, `src/core/*`, `src/modules/*`, `src/infrastructure/*`, `src/security/*`, `src/shared/*`, `src/presentation/*`.
- `scripts/check-module-boundaries.py`, `scripts/verify-foundation.sh`.
- Existing migration, architecture, security, and ADR documents.

## 2. Verified repository facts

### Legacy product shape

- The legacy product is a Node.js/TypeScript npm package with one user executable named `kavrix`.
- Active release packages are `apps/cli` plus private packages `core`, `schemas`, `crypto`, `key-files`, `storage`, `runner`, and `tui`.
- The public command tree has 109 canonical help routes and zero aliases as pinned by `apps/cli/test/public-command-help.test.ts`.
- Hidden but functional command families include `destroy`, `view`, `stats`, `has`, `recovery`, `vault`, `key`, and `frames`.
- The Rust scaffold catalogs 106 executable leaf routes. Non-executing help groups explain the difference between 109 help routes and 106 executable leaves.
- Legacy version at the audit commit is 0.3.4.

### Legacy implementation breadth

The legacy implementation includes real implementations for:

- legacy flat v2 vault operations;
- multi-vault encrypted database containers;
- file and MongoDB storage adapters;
- portable owner keys, share keys, recovery kits, revision anchors, and session unlock files;
- structured contexts/services/items/fields/notes and item history;
- flat-to-structured projection;
- shell-free process execution and environment injection;
- stored policies, exact operation rules, grants, confirmation, audit, policy tooling;
- project configuration discovery and validation;
- agent broker launch and broker-mediated execution;
- import/export/backup/firewall restore;
- keychain-backed session unlock;
- Ink-based TUI and onboarding;
- npm self-update.

### Internal but not shipped product surface

The legacy tree contains collaboration, device identity, rotation, attachment, and template-migration schema/crypto machinery that is not exposed as a complete user workflow in 0.3.4. These must not be documented as shipped features. Examples:

- collaborative multi-user vaults, device registries, operation tombstones, invite/transfer flows;
- recipient-based fine-grained sharing;
- attachment creation or attachment lifecycle commands;
- generalized template migration execution;
- biometric unlock;
- cloud service, hosted sync, or remote administration.

### Current Rust implementation facts

- Exactly one Cargo package and one binary target exist.
- 106 executable leaf commands are registered and each has a dedicated folder with `args.rs` and `command.rs`.
- Centralized clap parsing and typed dispatch are implemented.
- `kavrix frames` is the only useful executable introspection workflow.
- All feature services are fail-closed deferred boundaries returning typed `UNIMPLEMENTED` errors with exit code 1.
- Secret ownership/redaction primitives, authorization vocabulary, typed IDs, time/validation helpers, output envelopes, infrastructure ports, and lifecycle/context types exist.
- No real vault encryption/decryption, storage adapter, protected filesystem implementation, locking, keychain access, process execution, policy/grant evaluation, agent broker, backup/recovery, interactive TUI, desktop app, or MongoDB workflow exists.
- The current scaffold has 35 passing unit tests as verified locally with `cargo test --locked --quiet` on 2026-12-01.

## 3. Audit corrections to prior working docs

The pre-existing migration inventory is valuable but must not be treated as infallible. This audit found these corrections:

1. **Legacy test counts were overstated/mismatched in `docs/migration/feature-inventory.md`.** Mechanical tree inspection at commit `b98c9fc` found 196 `.test.ts`/`.test.tsx` files: `apps/cli` 81, `core` 2, `crypto` 18, `key-files` 24, `runner` 1, `schemas` 21, `storage` 12, `tui` 37. The older inventory's counts (82/19/25/13 and TUI 13) are not accurate for the pinned tree.
2. **Legacy `docs/security-testing.md` is internally stale.** It still says the CLI contract suite covers 116 canonical nodes and 17 alias routes, while the actual pinned test asserts 109 canonical routes and zero aliases. The test is authoritative.
3. **The domain-string table in `docs/migration/compatibility.md` is incomplete.** Mechanical extraction found 121 domain-like literals, including many internal collaboration domains. Several load-bearing strings include `/v1` suffixes omitted or generalized in the handwritten table, for example `kavrix/session-unlock-aad/v1`, `kavrix/authorization-state-aad/v1`, `kavrix/database-backup-aad/v1`, and `kavrix/vault-export-aad/v1`. The Rust port must transcribe from source/tests, not the summary table.
4. **Current security docs incorrectly described the Rust tree as having no source implementation or no executable.** The foundation now exists. Those docs must be updated to distinguish “no production feature implementation” from “no code at all.”
5. **Portable key file grammar is now confirmed from source.** Unprotected files are exactly 7 lines; protected files exactly 17 lines; headers are fixed-order, strict ASCII, LF-terminated, maximum 16,384 bytes, and the protected AEAD AAD is an ASCII serialization of the armor/header content rather than a generic JSON context.

## 4. Feature implementation status taxonomy

Use these distinctions consistently:

- **Legacy shipped:** implemented and exposed in the pinned 0.3.4 executable.
- **Legacy internal:** implemented schemas/services/tests but not a complete user-facing workflow.
- **Legacy documented-only:** described in docs but contradicted by code or unsupported.
- **Rust scaffolded:** parser/route/service boundary exists but workflow fails closed as unimplemented.
- **Rust implemented:** real workflow exists in the shared service layer.
- **Rust verified:** implementation plus required negative/integration/platform evidence exists.
- **Planned enhancement:** not in legacy 0.3.4, required by the revised product vision.
- **Deferred/out of scope:** explicitly not part of the current product commitment.

## 5. High-level legacy-to-target inventory

| Area | Legacy 0.3.4 status | Current Rust status | Revised product direction |
| --- | --- | --- | --- |
| Flat credential CRUD | Legacy shipped | Scaffolded/unimplemented | Preserve compatibility; expose as simple credential workflows |
| Structured context/service/item hierarchy | Legacy shipped | Scaffolded/unimplemented | Migrate to optional folder + credential model |
| Typed fields | Legacy shipped with broad type enum | Scaffolded/unimplemented | Unified credential fields and templates |
| Notes | Legacy shipped | Scaffolded/unimplemented | Preserve encrypted notes and pinning |
| Tags/expiry/rotation metadata | Legacy schema/model exists; limited CLI exposure | Not implemented | Planned first-class credential metadata |
| Version snapshots/history | Legacy shipped for item snapshots; older isolated history metadata-only | Scaffolded/unimplemented | Preserve bounded authenticated history |
| Multi-vault database container | Legacy shipped | Scaffolded/unimplemented | Preserve; simplify user terminology |
| Storage profiles | Legacy shipped | Scaffolded/unimplemented | Advanced settings only |
| File storage | Legacy shipped | No adapter | Default storage backend |
| MongoDB storage | Legacy shipped with transactions/TLS policy | No adapter | Advanced zero-knowledge backend |
| Policies/grants/audit | Legacy shipped | Scaffolded/unimplemented | Shared authorization engine across all interfaces |
| Agent broker | Legacy shipped | Scaffolded/unimplemented | Core product differentiator |
| Recovery kits | Legacy shipped | Scaffolded/unimplemented | Preserve, with explicit grant-discard semantics |
| OS session unlock | Legacy shipped | Scaffolded/unimplemented | Preserve native keychain integration |
| TUI | Legacy Ink TUI shipped | Not implemented | Rewrite with Ratatui using shared services |
| Desktop | Absent | Not implemented | Planned Tauri + React interface |
| npm self-update | Legacy shipped for npm installs | Scaffolded/unimplemented | Replace with native distribution/update design |
| Collaboration/sharing protocol | Legacy internal/incomplete | Not implemented | Explicitly deferred |
| Attachments | Schema/encryption machinery; transfer limitations; no complete user lifecycle | Not implemented | Do not claim; future enhancement |
| TOTP generation | Field type can store seed; no generation workflow | Not implemented | Do not claim generation |
| SSH key/cloud credential templates | Schema has related field types/templates, but no simplified user-facing template workflow | Not implemented | Planned enhancement |

## 6. Detailed inventory ownership

- Exact legacy CLI commands, flags, input frames, output contracts, hidden routes, discrepancies: [command-inventory.md](command-inventory.md).
- Byte/format compatibility requirements: [compatibility.md](compatibility.md) and the corrected product-facing summary in [data-compatibility.md](data-compatibility.md).
- Legacy functional inventory: [feature-inventory.md](feature-inventory.md).
- Legacy-to-revised product mapping: [feature-parity.md](feature-parity.md).
- Command compatibility/adaptation plan: [command-compatibility.md](command-compatibility.md).
- Credential hierarchy migration plan: [credential-model-migration.md](credential-model-migration.md).
- Phase plan and acceptance gates: [implementation-phases.md](implementation-phases.md).

## 7. Migration risks requiring explicit decisions

1. Context/service/item simplification must preserve stable authorization bindings; display names cannot become security identity.
2. Legacy flat names can contain `/`; they must not be reinterpreted as folder paths.
3. Canonical legacy field references are name/path based. The revised stable-ID reference format is an open compatibility decision.
4. Structured payload version 2 is rejected by older legacy clients; migration and rollback need explicit one-way-door documentation.
5. Attachments and legacy isolated history ciphertext cannot be rebound in structured export; whole-database backup is the only preservation path.
6. Recovery use rotates owner access but cannot erase copied ciphertext snapshots.
7. Imported policies must remain inert until explicit activation.
8. Restored firewall state must discard archived grants.
9. The uneven legacy `--session` coverage is probably an oversight; expanding it changes behavior and needs a decision.
10. The bare-grant creation comment is false in the legacy binary; `grant create` is the compatible form.
11. The destroy MongoDB stdin-frame documentation contradicts implementation order; implementation order is the consistent choice but must be confirmed with fixtures/tests.
12. npm self-update has no compatible meaning for a native Rust binary and must be replaced rather than copied.
13. Tauri packaging still requires native install/update/removal evidence. ADR 0010 resolves the former single CLI/GUI executable constraint by approving synchronized `kavrix` and `kavrix-desktop` entry-point binaries over one engine.

## 8. Documentation conflicts discovered

- Legacy docs sometimes use “service” and “group” interchangeably; product terminology must now use **folder** for organization and **credential** for items.
- Some legacy docs still describe retired aliases or stale help-route counts. Tests and implementation win over prose.
- The product vision asks for Tauri's recommended `src-tauri` structure while existing Rust architecture requires one root package. This is not automatically contradictory, but the exact layout requires an ADR and a Phase 1 spike. See [../architecture/desktop-ipc.md](../architecture/desktop-ipc.md) and ADR 0006.
- The phrase “production-grade” is a goal, not a current status. Neither the legacy nor Rust implementation may be described that way without current evidence.

## 9. Immediate constraints for all future agents

- Do not delete or rewrite legacy evidence in `main` or the pinned migration docs.
- Do not implement simplified commands as parallel business logic.
- Do not mark a scaffolded command as implemented because it parses or prints help.
- Do not copy legacy cryptographic constants from secondary docs alone; verify against source and fixtures.
- Do not treat collaboration/attachment/template schema presence as user-facing support.
- Do not use real user secrets or production databases in tests.

