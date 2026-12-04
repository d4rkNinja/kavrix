# Handoff: Feature 04/05 documentation (folders, tags, secure notes, migration)

**Agent role:** documentation agent (heavy-task-agent, SWE-2.1 Max)  
**Date:** current session  
**Feature IDs:** `KAV-CRED-008`, `KAV-CRED-009`, `KAV-CRED-010`, `KAV-DATA-008`  
**Canonical role followed:** heavyweight delegated documentation scope per orchestrator delegation; ownership limited to `docs/` and `.devin/agents/handoffs/`. No source, Cargo, test, or frontend files were modified. No commits made.

## What was produced

### New files

- `docs/features/folder-management.md` — feature spec for `KAV-CRED-008` (status: target spec with implemented Rust subset, verification incomplete).
- `docs/features/tag-management.md` — feature spec for `KAV-CRED-009`.
- `docs/features/secure-notes.md` — feature spec for `KAV-CRED-010`.
- `docs/architecture/credential-organization.md` — encrypted-at-rest organization model, schema invariants, service/transaction boundary, TUI/desktop composition, known gaps.
- `docs/contracts/organization.md` — typed contracts for `OP-FOLDER-001`–`007`, `OP-TAG-001`–`008`, `OP-CRED-009` with interface mapping table.
- `docs/contracts/secure-notes.md` — typed contracts for `OP-NOTE-001`–`008` with interface mapping table.
- `docs/security/organization-security.md` — organizational-only boundary, encryption at rest, sensitive-note handling, authorization gates, plaintext-lifetime notes, open security review items.
- `docs/migration/organization-migration.md` — authoritative implemented-behavior doc for `migrate preview`/`migrate apply`: fixed mapping rule, conflict vocabulary, backup format limitation (no restore workflow), marker semantics, evidence, deviations.

### Updated files

- `docs/architecture/credential-model.md` — corrected the stale "no folder support" sentence.
- `docs/cli/cli-commands.md` — added organization/note/migration route reference with exact flags; documented `note copy` CLI gap and the `note add` fail-closed deviation.
- `docs/contracts/application-operations.md` — added `OP-FOLDER-*`/`OP-TAG-*`/`OP-NOTE-*` rows; updated `OP-CRED-009` and `OP-DATA-012`–`014` to implemented-subset status.
- `docs/contracts/cli-commands.md` — implementation note now reflects implemented organization/migration routes.
- `docs/contracts/credentials.md` — corrected six stale folder/notes-deferral statements; folder authorization-inheritance prohibitions retained.
- `docs/contracts/desktop-commands.md` — implemented organization IPC command rows (`folder_*`, `tag_*`, `credential_move`/`credential_bulk_move`, `note_*`) plus a transport-notes section (bounds, `note_list_for_credential` single-request shape, missing raw-IPC evidence).
- `docs/engineering/feature-traceability.md` — credential row rewritten with spec/contract links; new folder/tag/secure-note rows; data-management row points at the implemented migration subset.
- `docs/engineering/validation-evidence.md` — new `KAV-CRED-008/009/010` snapshot section listing exactly what evidence exists and what must not be claimed.
- `docs/features/credential-management.md` — deferral list updated; organization features now cross-referenced.
- `docs/features/interface-parity.md` — new parity rows for folders/tags/notes/migration with per-interface caveats; live-evidence paragraph updated.
- `docs/migration/command-compatibility.md` — note-route shape deviation, note content stdin-frame contract, and organization/migration route additions recorded as numbered notes.
- `docs/migration/credential-model-migration.md` — implementation-status pointer distinguishing target spec from implemented behavior.
- `docs/migration/data-compatibility.md` — payload version 3 additive-organization semantics and one-way-door impact.
- `docs/product/feature-catalog.md` — `KAV-CRED-008/009/010` rows now Implemented with precise evidence-scope wording.
- `docs/security/secret-reveal.md` — secure-note reveal/copy coverage added.

## Commands run / gate evidence

- `python3 -B scripts/check-docs.py` — **passes** on the final tree (run after all edits).
- No other gates were run: this scope is documentation-only; running the full verification sweep is the orchestrator/finalization responsibility. No verification claims beyond recorded handoff evidence were made anywhere in the docs.

## Evidence basis

Documentation was written from primary source reads (`src/modules/credential/folders/`, `src/modules/credential/tags/`, `src/modules/note/`, `src/modules/migration/`, `src/commands/support/organization_ops.rs`, route `args.rs` files, `src/infrastructure/ipc/organization.rs` + `credential.rs`, TUI state/key handling, frontend IPC contract names) plus the three authoritative handoffs (`feature-04-05-organization-notes.md`, `feature-04-05-migration-tooling-handoff.md`, `desktop-context-menus.md`).

## Inconsistencies discovered and documented (need orchestrator triage)

1. **`note add` remains fail-closed.** The legacy-shaped `note add` route parses arguments but delegates to the generic credential `UNIMPLEMENTED` path while every other note route is wired. Documented in `docs/cli/cli-commands.md` and `docs/migration/command-compatibility.md`. Decide: wire it as a legacy compatibility adapter to `note create`, or remove the parser surface.
2. **Misleading note-group help.** `src/commands/note/mod.rs` describes notes as "attached to credential items" although standalone notes are first-class. Source fix belongs to an implementation agent.
3. **Legacy vs modern note shape divergence.** Legacy `note list|add|show|remove <item> --context … --service …` positional semantics are not preserved. Recorded as an intentional-or-unapproved deviation in command-compatibility.md — the orchestrator should confirm this is an accepted compatibility break or schedule adapter work.
4. **`TagMutationReceipt.tag_revision` hardcoded to `0`** on assign/unassign/merge/remove (source lines ~274/308/375/437 of `src/modules/credential/tags/mod.rs`) even though merge increments the target revision internally. Documented as a defect/ambiguity in `docs/contracts/organization.md`; implementation fix decision pending.
5. **Legacy embedded notes unmigrated.** `item.notes` are counted in migration reports (`note_count`) but never converted into secure notes; they remain opaque preserved data. Documented as a limitation in `docs/migration/organization-migration.md` and the secure-notes spec.
6. **TUI editor uncertainty.** The note editor was mid-upgrade by another agent during documentation (cursor movement/undo/preview work visible in state types). The docs deliberately document only the conservative committed baseline and mark the upgrade as in progress; the final editor surface needs a documentation touch-up once that agent lands.
7. **Protected stdin frame limit** is 5 total frames in the Rust implementation (vs legacy 7) — pre-existing deviation affecting how many secret frames note create/edit can combine; documented as actual behavior in `docs/cli/cli-commands.md` frame-order section (unchanged, already correct) but the count deviation vs legacy is not explicitly called out in command-compatibility.md note 2 — candidate for a follow-up line.
8. **`.devin/agents/handoffs/task-handoff.md` shows as modified in git status** but was not written by this agent — likely parallel work or a pre-existing tree change; left untouched.

## Sections intentionally left for orchestrator finalization

- TUI note-editor final behavior documentation (blocked on the parallel editor upgrade).
- Raw desktop-IPC probe results once the probe harness runs — `docs/contracts/desktop-commands.md` explicitly marks this evidence as missing.
- Full gate-sweep results for the combined tree — `docs/engineering/validation-evidence.md` states none exists; update when the sweep is run.
- Security review sign-off items listed in `docs/security/organization-security.md` (plaintext lifetime in IPC/JS, capability granularity, audit integration, inheritance regression coverage, clipboard parity).

## Limitations of this documentation pass

- Exact CLI flag spellings for a few rarely-used routes were transcribed from `args.rs` reads; a black-box `--help` sweep was not run (no CLI execution evidence exists for the new routes at all).
- The TUI keybinding table in the contract docs reflects the state.rs/key-handler reads at documentation time; the in-flight editor upgrade may add keys.
- No screenshots, terminal sessions, or runtime probes were produced — per scope, this was documentation-only work.

## Status recommendation

Docs consistently use "implemented subset / verification incomplete" language; nothing in the documentation set claims Verified status for any Feature 04/05 surface. `python3 -B scripts/check-docs.py` passes.
