# Migration roadmap: TypeScript CLI → native Rust (historical working document)

> **Status: historical working document / active planning artifact.** This is
> the phased plan for replacing the removed Node.js/TypeScript implementation
> (legacy commit `b98c9fc`, published as `kavrix@0.3.4` on npm) with the native
> Rust implementation in this repository. Until the final phase gates pass,
> **the published npm package remains the authoritative production release**
> and the Rust implementation remains a development preview. Nothing in this
> document authorizes publishing, tagging, or releasing anything.

## 0. Ground rules (apply to every phase)

1. **Legacy main stays authoritative until Phase 6 validation completes.**
   Users' existing vaults, key files, recovery kits, and automation were
   written by `kavrix@0.3.4`. The native binary is not a replacement for any
   user until it provably reads — and where required writes — those artifacts.
2. **Read compatibility is non-negotiable; write compatibility is scoped.**
   The native CLI must *read* every legacy format (key files, v2 flat vaults,
   database containers, anchors, backups, exports, registries, session blobs,
   recovery kits). *Writing* legacy-format artifacts is required only where a
   phase gate says so (e.g. mutation commands must round-trip against legacy
   readers); new native-only formats may be introduced only through an
   explicit versioned-format decision, never silently.
3. **Fixtures before deletion of evidence.** The pinned legacy tree at
   commit `b98c9fc` must be used to generate the fixture corpus in
   compatibility.md §9 before the reference checkout is discarded. Fixtures
   live in `compat/fixtures` with plaintext manifests.
4. **No format invention.** Cryptographic parameters, domain strings, AAD
   layouts, armor grammars, and canonical-JSON rules are transcribed from
   legacy source with test vectors, not re-derived from this document. Where
   this document and legacy source disagree, legacy source wins and this
   document is corrected.
5. **Zero aliases, stable exit codes, stable output shapes** are part of the
   compatibility surface (command-inventory.md). Any deliberate deviation is a
   documented decision with rationale — implemented in one place, tested, and
   reflected in user-facing migration docs.
6. **The known legacy discrepancies are decided, not copied.** Before Phase 2
   begins, record explicit decisions for: the nonexistent bare-grant creation
   form (command-inventory §9.1), the destroy frame-order documentation bug
   (§9.2), the stale alias comments (§9.3 — decision: zero aliases, no
   comments copied), the uneven `--session` coverage (§9.4), and the
   write-only `config.toml` artifact.
7. **Security regression is a release blocker in both directions.** The native
   implementation must not be weaker than legacy anywhere (bounds, fail-closed
   behavior, uniform authentication failure, TLS policy, permissions), and
   where Rust allows strictly stronger guarantees (memory hygiene, type
   safety), the stronger guarantee is adopted without waiting for parity
   elsewhere.

## Phase 1 — Format truth and fixture corpus (no user-visible change)

**Goal:** pin every byte-level contract with executable evidence.

- Transcribe the portable-key-file grammar (exact headers, ordering, line
  wrapping), canonical-AAD layout (per-field length-prefix widths), canonical
  JSON rules, registry validation regexes, and the domain-string table from
  legacy source into the native crypto/specification modules.
- Generate the fixture corpus (compatibility.md §9 items 1–9) using the legacy
  implementation, with plaintext manifests of expected outcomes.
- Write Rust decoders for: key files, anchors, authorization state, v2 flat
  vault records, database containers, backup archives, export archives,
  recovery kits. Prove decode correctness against the fixtures in CI.
- Exit criteria: every fixture decodes to its manifest; tamper vectors
  (bit-flips, AAD swaps, truncated files, parameter manipulation) fail closed
  in the Rust decoders exactly as legacy tests demonstrate for the TypeScript
  ones.

## Phase 2 — Local vault operations parity (file datastore, legacy + container)

**Goal:** the native CLI performs the core vault lifecycle against real
legacy-produced data files.

- Implement: `init` (scripted JSON form first; interactive onboarding is
  Phase 5), `add`, `get`, `ls`, `rm`, `mv`, `has`, `stats`, `view`, `doctor`,
  `doctor health` for file-backed profiles; profile registry read/write with
  the v1→v2 one-way ratchet; revision anchors; lock files and atomic
  publication; owner-only permission enforcement and repair (macOS/Linux
  first, Windows following in the same phase — no phase is complete with a
  platform hole in a security boundary).
- Mutation commands must round-trip: artifacts written by the native CLI are
  re-read and verified by the legacy CLI in an integration harness (the
  pinned tree stays buildable in a scratch location for exactly this purpose
  until Phase 6).
- Structured model: `context`/`service`/`item`/`field`/`note` families and
  `item history` with archive/restore semantics.
- Exit criteria: legacy CLI reads native-written vaults and vice versa;
  command inventory rows for these families verified one-by-one (flags,
  defaults, stdin frames, exit codes, output shapes) against both binaries on
  the same fixture corpus.

## Phase 3 — Execution firewall parity

**Goal:** `run`, `policy`, `grant`, `audit` match legacy behavior.

- Shell-free spawn, minimal environment, injection, redaction, output caps,
  exit propagation, Windows script-target refusal; project-file discovery and
  validation with fail-closed ambiguity.
- Policy schema, storage, evaluation order, lint/diff/suggest/explain/check,
  mode, import/candidates; grants with TTL/max-uses/clock-invalid semantics;
  the 512-event encrypted audit ring.
- The `--session` coverage decision from rule 6 is implemented here.
- Exit criteria: the command-inventory contract matrix for these families
  passes on both binaries against shared fixtures; behavioral contracts
  (compatibility.md §7 items 1–8, 11) verified.

## Phase 4 — Agent broker, sessions, recovery, backup/export/import, MongoDB

**Goal:** the remaining storage backends and advanced workflows.

- OS keychain integration per platform (macOS Keychain, Linux Secret Service,
  Windows PasswordVault) with session blob compatibility.
- Recovery kit lifecycle on both legacy v2 and container vaults.
- `backup`/`export`/`import archive`/`import env`/`db migrate` with archive
  round-trips verified both directions against the legacy CLI.
- Agent broker with the same concurrency bounds, token handling, and audit
  behavior.
- MongoDB zero-knowledge adapter: TLS policy, transactions, collection
  layout, document shapes. Requires a real transaction-capable MongoDB
  replica-set integration test — a unit double is not evidence.
- `destroy` (with the corrected frame order per the rule-6 decision) and the
  hidden legacy commands.
- Exit criteria: fixtures item 9 round-trips; real-MongoDB integration suite
  green on all three desktop platforms; keychain flows tested on real OS
  keychains per platform, not mocks.

## Phase 5 — Interactive surfaces: TUI, onboarding, update, polish

**Goal:** feature-complete interactive experience.

- The 13-screen TUI with themes, palette, filtering, idle-lock, mouse modes,
  reduced-motion/screen-reader/ASCII fallbacks. Screen layout may be
  re-designed (it is UX, not wire format) but the user-visible behaviors
  inventoried in feature-inventory.md §9 are preserved or deliberately
  changed with rationale.
- Interactive `init` onboarding (deciding the fate of the write-only
  `config.toml` — recommended: stop writing it, note in user migration docs).
- Native self-update design (the npm-specific legacy `update` does not
  translate; packaging channels for the native binary are defined here).
- `frames` introspection, full help output, bare-invocation behavior.
- Exit criteria: interactive smoke matrix per platform; help/output diff
  harness shows zero unexplained deltas against the command inventory.

## Phase 6 — Replacement validation and authority transfer

**Goal:** the native binary becomes the authoritative release.

Gates (all required, no substitutions):
1. Full command-inventory verification matrix green — every row in
   command-inventory.md verified against the native binary, with each
   deliberate deviation documented and justified.
2. Fixture corpus green in CI on macOS, Linux, Windows.
3. Real-MongoDB replica-set integration evidence on all three platforms.
4. Real-keychain, real-terminal, real-restore evidence per platform (the
   docs/AGENTS.md rule: a unit double is not platform evidence).
5. Upgrade/rollback path validated: a user's existing 0.3.4 state is adopted
   by the native binary with zero manual conversion, and the documented
   rollback (reinstalling the npm release) still reads anything the native
   binary wrote — i.e. write-compatibility for all mutated formats, or an
   explicitly documented one-way-door list.
6. Coverage, lint, boundary, and packaging gates per the repository
   verification rules; reproducible artifacts; supply-chain review; the
   platform matrix evidence attached to the release notes.
7. User-facing migration documentation written against the final tree (what
   carries over, what changed, the decided deviations list).

Only after these gates does authority transfer: the native binary becomes the
documented product, the npm TypeScript release is marked deprecated/superseded
in user docs, and this roadmap plus the inventories remain as historical
evidence of what was migrated.

## Explicitly deferred / out of scope

- Collaborative/multi-device MongoDB families (device registries, operation
  tombstones, invite flows) — present in legacy schemas, never shipped as user
  workflows in 0.3.4; not part of replacement validation. Revisit as new
  feature work after Phase 6.
- npm/pnpm/Node tooling of any kind in the product or its build.
- Hosted-service or `apps/api` work — Kavrix remains local-first.
- Biometric unlock — was never in legacy; not a parity item.

## Open decision register (must be empty before Phase 6)

| # | Question | Reference | Status |
| --- | --- | --- | --- |
| 1 | Implement bare `grant <secret>` creation sugar or keep `grant create` canonical? | command-inventory §9.1 | open — recommendation: canonical only, matching legacy binary behavior |
| 2 | Confirm destroy frame order URL-first and correct the frames documentation | command-inventory §9.2 | open — recommendation: implementation order wins |
| 3 | Should `--session` cover the execution/structured families (superset) or match legacy exactly? | command-inventory §9.4 | open |
| 4 | Drop, keep, or repurpose the write-only `config.toml`? | feature-inventory §10 | open — recommendation: drop |
| 5 | Exact per-command `--limit` bounds replication vs unification | command-inventory §9.5 | open — verify against legacy source |
| 6 | `--output-key-file` vs `--destination` precedence when both given | command-inventory §9.5 | open — replicate `outputKeyFile ?? destination` unless intentionally changed |
| 7 | Native update/packaging channel design | roadmap Phase 5 | open |
| 8 | Canonical-JSON collation corner cases (unicode ordering, number forms) | compatibility §6 | open — close with generated vectors in Phase 1 |
