# Feature 10/11 working notes (internal implementation continuity)

Baseline: branch main-rust, working tree already contains uncommitted Feature 08/09 storage/profile changes; preserve them. `cargo check --locked --all-targets` passed before Feature 10/11 changes.

Key facts established:
- Central crypto primitive contract exists in `src/security/crypto/mod.rs`; implementation in `src/infrastructure/crypto/mod.rs` using XChaCha20-Poly1305 detached, Argon2id bounds 65536-262144 KiB/3-10 passes/4-16 lanes/16-byte salt/32-byte output, HKDF-SHA256, HMAC-SHA256, SHA256, getrandom. Known-answer tests already present.
- Database formats in `src/modules/database/{crypto,documents,factory}.rs` already implement legacy database/vault envelopes, binary AAD, key slots, catalog/payload digest, owner/vault/root verification, and HMAC revision-anchor serialization/verification.
- `src/modules/database/keyfile.rs` implements only database owner key armor version 1: exactly 10 strict ASCII LF lines, `-----BEGIN KAVRIX DATABASE KEY-----`, canonical-JSON/base64url derivation, AAD canonical JSON with domain `kavrix/database-key-file/v1`, max 256 KiB.
- Legacy origin/main key file also supports version 2 local-share keys: same 10 lines but `Version: 2`; plaintext payload = 1 byte bootstrap presence + u32be anchor byte length + 32-byte portable key + canonical JSON DatabaseRevisionAnchor metadata (databaseId,databaseRevision,catalogMetadataDigest,vaultHeads; no authenticationTag). v1 ciphertext exactly 32 bytes, v2 ciphertext bounded and at least 37 bytes. Version 2 AAD includes format version 2.
- Legacy revision anchor semantics: trusted local anchor at `<keyfile>.database-anchor`; HMAC key HKDF-SHA256(root, 32 zero salt, `kavrix/database-revision-anchor/v1`, 32); rollback if observed database revision lower; same revision with different catalog digest is fork; per-vault rollback/fork analogous; vault deletion only accepted at newer database revision; exact-read mode requires exact vault set.
- Credential unlock currently parses owner key, verifies owner slot/catalog/vault, but does not enforce or advance revision anchors. Mutations update vault/database records but never update anchors. This is a major Feature 10 gap.
- CLI key routes exist but scaffolded: hidden `key status|verify|copy|rewrap` delegate to Recovery fail-closed; visible `db key status|create` delegate to Database fail-closed. Secure stdin helper is `src/commands/support/credential.rs::unlock/read_frames`, max frame constant currently MAX_ONBOARDING_FRAMES=5 in init frames (contract docs say 7 — inconsistency to resolve carefully).
- ServiceRegistry has typed extensions for onboarding/credential/folder/tag/note/profile/database/vault only. Need add typed key/security services or another narrow composition path. FeatureArea has no Security/Key variants.
- Existing `CredentialService` keeps invocation-scoped unlocked roots in `UnlockedState`; no global plaintext cache. It does not store key-file path currently.
- Store port is zero-knowledge in `src/modules/database/store.rs`: create/update/read/list plus transactions. File/Mongo implementations in infrastructure.
- Protected filesystem contract in `src/security/protection/mod.rs`; concrete `LocalProtectedFileSystem` in infrastructure. Use it for all key/anchor reads/writes.
- Legacy `createLocalShareKey` writes only the v2 share key file; bootstrap anchor is inside it. On first open, if no usable anchor exists and bootstrap exactly matches authenticated observed state, it creates `<sharekey>.database-anchor`, verifies, then consumes bootstrap by rewriting the key file as v2 with bootstrap null. It does not create a separate anchor at share creation time.

Implementation plan chosen before context compression:
1. Extend keyfile.rs for v1+v2 parse/open/serialize while preserving v1 bytes exactly. Add rich opened type with format/bootstrap while retaining existing tuple wrapper for compatibility.
2. Add revision-anchor helper functions in database/factory or a new database/anchor module: observed anchor metadata from database+vaults; authenticated parse; compare trusted/observed with rollback/fork/exact-set semantics; serialize/write/verify helpers usable by KeyService and later mutation integration.
3. Create `src/modules/key/` centralized KeyService (business owner) using crypto/fs/stores/clock. Operations: status, verify, change_passphrase (rewrap v1 owner key), copy_protected_key, create_share_key (v2), validate binding. No root-key rotation. Keep portable/root keys zeroized, no public raw key API. Integrate profile resolution/storage opening patterns without duplicating business rules as far as practical.
4. Create SecurityService or module for read-only security status/inspect/verify/crypto/integrity using shared crypto/profile/store verification. No misleading score.
5. Wire services through ServiceRegistry/bootstrap, then implement CLI command-per-folder adapters. Reconcile `key change-passphrase` and existing `key rewrap`; `db key status/create` become adapters to same KeyService (create means share-key creation only if that is the existing legacy semantics; verify carefully before final).
6. Add CLI security namespace with status/inspect/verify/crypto/integrity folders.
7. Implement TUI and desktop only after shared service compiles. Reuse existing IPC/React/TUI patterns; no business logic in interfaces.
8. Tests: keyfile v1/v2 KAT/tamper/malformed/cross-binding; anchor rollback/fork/missing/exact-set; lifecycle rewrap/copy/share; canary redaction; CLI contracts; real IPC where feasible.
9. Documentation and handoff must accurately distinguish implemented/blocked/unverified. Do not claim Feature 12 recovery or Feature 13 policy.

Potential conflicts/gaps to resolve:
- `open_key_file` currently requires passphrase length 16..=1MiB even for unlock; feature spec says new passphrases minimum 16, unlock accepts arbitrary length and fails uniformly. Centralize validation rather than duplicating.
- current revision-anchor parse/metadata shape includes domain/format/version in metadata helper; preserve exact legacy bytes. Inspect before changing.
- anchors after mutations are not integrated. Full integration may require credential/vault service mutation paths and ambiguous-commit handling; do it carefully or document incomplete rather than fake success.
- working tree feature 08/09 changes are uncommitted and must not be overwritten.


Progress checkpoint after initial implementation:
- `keyfile.rs` now parses/serializes legacy owner armor v1 and local-share armor v2 in one codec. v2 payload and bootstrap validation implemented; unlock accepts arbitrary-length passphrases (bounded at 1 MiB) while new passphrase validation remains 16 bytes minimum.
- `database/anchor.rs` now implements observed/bootstrap anchor construction and legacy monotonic transition comparison (rollback/fork/exact-vault-set) plus authenticated verification helper.
- New `modules/key` `KeyService` exists with status/verify/change_passphrase/copy_protected_key/create_share_key. It resolves profiles, validates protected files, authenticates key files, validates owner-slot/database bindings, verifies catalog/all vaults, and requires exact current revision-anchor equality.
- `FeatureArea::Key` and typed `key_service` registry extension added; bootstrap composes KeyService.
- CLI adapters implemented in `commands/support/key_ops.rs`; routes wired: `key status|verify|copy|rewrap`, `db key status` (currently authenticated verify), `db key create` (whole-database share key). `KeyOnly` template now includes profile/config and Mongo stdin flags.
- Compile passes but not yet tested end-to-end; security service, security CLI namespace, TUI, desktop IPC/React, anchor mutation integration, docs, and full evidence remain absent.


Checkpoint 2:
- Anchor advancement now integrated after credential vault mutations and vault create/rename/remove. Unlock requires exact trusted anchor equality. Anchor publication failure after commit poisons invocation state and returns ambiguous. Legacy-style lock transition is not yet implemented; document concurrency limitation unless fixed.
- Credential unlock passphrase minimum precheck removed; arbitrary-length input now reaches KDF and fails uniformly. Keyfile serializers now enforce 16-byte minimum/1MiB maximum on write.
- SecurityService exists with static crypto information, structural status/inspect, active verify_integrity delegating to KeyService.
- CLI security namespace and key change-passphrase/share folders added; central route count 162. Commands compile. Key CLI now can probe whether profile backend is MongoDB for correct secret frames.
- Targeted integration tests passed before the latest small CLI/keyfile changes: 6 key lifecycle, 10 credential integration, 10 vault-related filtered tests.
- Subagents running: TUI implementation (376cc804), desktop IPC/React (adba185b), adversarial tests (6deb7a6c).
- Next core gap: first-use consumption of v2 local-share bootstrap in CredentialService unlock; then docs/full gates/review.


Checkpoint 3:
- v2 share-key first unlock now implemented in CredentialService: exact bootstrap/observed comparison, create-only anchor healing only when anchor missing, bootstrap removal by protected rewrite, second unlock uses the created anchor. Dedicated integration test passes.
- CLI init/key verify manually validated once before TUI subagent compile break. Manual lifecycle rewrap/copy/share validation was interrupted by concurrent TUI compile errors, not by a key-operation failure.
- Key mutation serializers validate candidate armor before publication. Copy publishes a matching authenticated destination anchor via the central publish helper.


Checkpoint 4:
- New docs written: architecture cryptographic-engine/key-hierarchy/key-lifecycle/secret-memory-model/security-service-boundaries; contracts security/key-management; security key-file-security/key-derivation/authenticated-encryption/associated-data/key-rewrapping/secret-memory-management/revision-integrity/internal-audit; migration cryptographic-compatibility/legacy-key-compatibility; features security-management/cryptography-management.
- Manual CLI evidence: init succeeded and `key verify --json` succeeded against generated file fixture before later subagent edits. This evidence remains valid for that revision but must be rerun after integration.
- Agents still running as of checkpoint. TUI agent introduced incomplete `start_key_flow` references causing cargo errors in presentation/tui and commands/tui. Do not fix those files while TUI agent is active. Desktop agent has begun `src/infrastructure/ipc/key.rs` and `security.rs`; QA agent created `src/infrastructure/security_key_adversarial_test.rs`.
- Own latest patch in KeyService: candidate armor validation before publication and central publish_current_anchor for copy destination. Not yet compile-verified because TUI errors stop the build first.
- Next: wait/incorporate agent results, repair integration, run full Rust/frontend gates, perform manual CLI lifecycle, review adversarial failures, raw IPC probes, then finalize validation docs and handoff.


Checkpoint 5 (near context rollover):
- QA subagent 6deb7a6c completed. Added `src/infrastructure/security_key_adversarial_test.rs` (1024 lines) and registered it cfg(test). Covers armor strictness, canonical encoding, real wrong-passphrase/tamper/binding, KDF rejection without invoking Argon2, v2 payload/bootstrap malformed matrix, and rollback/fork/vault-set anchor cases. It could not execute because TUI integration compile errors remain. No scoped production bug confirmed, but no execution evidence yet either.
- Docs/boundary gates pass after docs/catalog updates. `cargo audit` exits 0 with 4 allowed warnings: unmaintained chrono/paste, unsound transitive lru 0.12.5 RUSTSEC-2026-0253 and RUSTSEC-2026-0002. `cargo deny` exits 0 with default-feature warnings. Recorded in validation evidence.
- MongoDB endpoint 127.0.0.1:27017 closed; live Mongo evidence environmentally blocked, not waived.
- Feature catalog rows updated using allowed statuses; check-docs passes.
- `.devin/agents/handoffs/feature-10-11-security-key-management.md` exists as an explicit in-progress handoff skeleton, not completion evidence.
- TUI subagent 376cc804 and desktop subagent adba185b still running. Current compile errors are in their in-progress scope: commands/tui OrgServices missing key_context/keys/security; screens render_security missing/keymap type mismatch; app non-exhaustive TextAction. Do not overwrite their files. Once complete, integrate/repair, run fmt/check/clippy/test, execute adversarial and key lifecycle tests, rerun manual CLI lifecycle, inspect/repair desktop IPC/React, add raw IPC probes if absent, run frontend gates, perform security review, update evidence/handoff.
- A small key canary exposure test was appended in key_lifecycle_test but not run due TUI compile errors.


Checkpoint 6 after continuation:
- Desktop subagent adba185b completed successfully. Ten security/key IPC commands registered with typed secret transport, spawn_blocking, confirmations, ACL capability entries, React Security screen/dialogs/tests. Its targeted raw IPC probe passed; frontend typecheck/lint/test/build passed (183/183 tests). Full report in completion notification.
- QA adversarial tests now execute and pass 7/7 after two test corrections: CRLF mutation construction and fixed-order swapped headers categorized Malformed before authentication.
- Command folder contract fixed by renaming `src/commands/key/change-passphrase` and using a path attribute module.
- Full cargo test initially had 4 failures; 3 non-IPC failures fixed. Desktop agent reports IPC probe passes, but primary has not yet independently rerun it after integration.
- `cargo clippy --fix` applied mechanical fixes. Remaining clippy cleanup split: primary handles commands/TUI/IPC support files; rust-agent 5fda14ed owns modules/history/profile/vault/database/key/credential service cleanup. That agent is currently mid-edit and transiently introduced a compile error in history.rs; wait for completion before fixing it.
- Manual CLI lifecycle validation remains pending. Most recent attempt did not reach CLI because of the transient history.rs compile error.


Checkpoint 7:
- TUI subagent completed: security view, masked verify/rewrap/copy/share/integrity workflows, 82 TUI tests and full tests passed in its run; no interactive PTY evidence and no Mongo URI/profile override routing.
- Rust clippy subagent completed; primary integrated remaining cleanup. `cargo clippy --locked --all-targets -- -D warnings` passed with zero warnings after final fixes.
- Full cargo test passed once after integration: 328 lib tests + 14 cli_blackbox + 2 org_parity, all pass. Subsequent small changes added final full database verification after rewrap/copy and fixed duplicate `--json` on security commands, so targeted gates are being rerun.
- Manual file-backed CLI lifecycle now passed: `key change-passphrase`, `key copy`, `db key create` v2 share, `security verify`, `security status`; outputs verified true/verified. This is strong CLI evidence on macOS file backend only.
- Security review subagent fbf48876 is still running.
- Gates batch c41752 currently running: fmt/check/clippy/boundaries/docs/key lifecycle/raw IPC. Need record exact output then frontend/release evidence, security findings remediation, final docs/handoff.


Checkpoint 8 after independent security review:
- Review reported high file-store compare/write locking, medium anchor/bootstrap serialization, and medium overwrite-target findings. Initial remediations were implemented; focused re-review then found a new high vault-removal stale-predicate race plus residual bootstrap/Mongo/registry/lock-liveness issues.
- Local remediation now includes file-store mutation locks, transition locks across runtime commit+anchor publication, bootstrap in-lock state refresh, vault-removal in-lock predicate revalidation, narrow overwrite validation, key lifecycle transition/destination locks, registry lock unification, zero-length crash-lock adoption, and collision validation for both lock artifacts.
- Targeted regressions pass individually. Full gates are being rerun; final results must be copied into validation evidence before completion claims.
- MongoDB cross-key database-scoped locking remains an explicit architectural limitation. No live MongoDB evidence exists.


Checkpoint 9 final local validation:
- Focused security re-review confirmed vault-removal, file-backed bootstrap, and registry-writer remediations for cooperating processes with no new critical/high issue.
- Full gates after remediation passed: fmt, check, clippy zero warnings, module boundaries, docs, and `cargo test --locked` (334 lib + 14 CLI black-box + 2 org parity; one live MongoDB test ignored).
- A flaky/full black-box failure exposed overly conservative lock-only incomplete-installation handling; fixed so lock-only remnants are retryable while actual artifact remnants remain manual-inspection-only. The SIGKILL stale-lock black-box test passes.
- Release build passed (`cargo build --locked --release`, exit 0).
