# Feature 10/11 security and key-management handoff

**Status:** substantially implemented with strong macOS file-backed engineering evidence. **Not production-ready and not fully Definition-of-Done complete** because MongoDB transaction-capable evidence, interactive TUI evidence, production desktop/webview evidence, cross-platform evidence, true fuzz-corpus evidence, automated cross-interface parity execution, and completed independent final security review remain absent.

## Implemented behavior

### Shared cryptographic/key engine

- Centralized `CryptoPrimitives`/`RustCryptoPrimitives` boundary for reviewed AEAD, Argon2id, HKDF, HMAC, SHA-256, constant-time comparison, and operating-system CSPRNG operations.
- Versioned database/vault envelope verification and strict associated-data binding.
- Owner key-file v1 parsing/serialization/opening and local share-key v2 parsing/serialization/opening.
- Strict ten-line ASCII/LF armor, 256 KiB input bound, exact ordered headers, canonical base64/base64url and derivation encodings, exact nonce/tag/ciphertext sizes, opaque database/key-slot identity binding, and authenticated payload handling.
- Persisted Argon2id parameters admitted only within 64–256 MiB, 3–10 passes, and 4–16 lanes; out-of-policy metadata is rejected before derivation.
- `KeyService` implements structural status, authenticated verification, v1 passphrase rewrap, protected owner-key copy, and v2 whole-database share-key creation.
- Rewrap/copy now re-open the final file and repeat full database/catalog/vault/anchor verification before reporting success.
- `SecurityService` composes fixed crypto information, structural status/inspection, and authenticated integrity verification without duplicating key business rules.
- Revision anchors enforce exact current equality for verification/unlock and reject rollback/fork/non-exact vault-set substitution.
- Credential/vault mutations advance anchors after committed storage mutation. Post-commit anchor failure invalidates runtime context and reports ambiguity rather than silently continuing.
- v2 share-key bootstrap creates a missing anchor only after full authentication and exact canonical state comparison, then consumes bootstrap material by protected rewrite/readback. Existing invalid anchors are never overwritten.

### Interfaces

- CLI routes: `security crypto|status|inspect|verify|integrity`, `key status|verify|change-passphrase|copy`, and `db key create`.
- CLI secrets are collected only through masked prompts or documented protected stdin frames; passphrases/URIs are never accepted as argv.
- Ratatui security view and guided verify/integrity/passphrase-copy/share workflows are implemented with masked input, bounds, redacted debug output, confirmation, and fail-closed non-overwrite behavior.
- Desktop typed IPC commands registered: `security_status`, `security_inspect`, `security_verify`, `security_crypto_information`, `security_integrity_status`, `key_status`, `key_verify`, `key_change_passphrase`, `key_copy_protected`, `key_create_share`.
- Desktop uses camelCase `deny_unknown_fields` DTOs, size bounds, zeroizing secret transport fields, blocking crypto isolation, per-command capabilities, and explicit confirmation booleans.
- React security presentation exists under `desktop/frontend/src/features/security/` with strict response validation and no secret-bearing events/state persistence by design.

## Evidence on final integrated tree

Host: macOS arm64 development machine; synthetic secrets only; artifacts under `target/kavrix-test-tmp/`.

Passed:

- `cargo fmt --all -- --check`
- `cargo check --locked --all-targets`
- `cargo clippy --locked --all-targets -- -D warnings` (zero warnings)
- `cargo test --locked`: 328 lib tests, 14 CLI black-box tests, 2 org-parity tests, all passed; one live MongoDB test ignored without `KAVRIX_MONGOD`
- `cargo test --locked key_lifecycle_test --lib`: 8/8 passed after final rewrap/copy verification changes
- `cargo test --locked key_security_ipc_round_trip_and_transport_boundaries --lib`: passed
- `python3 -B scripts/check-module-boundaries.py`
- `python3 -B scripts/check-docs.py`
- `cargo build --locked --release`
- `npm --prefix desktop/frontend run typecheck`, `lint`, `test` (15 files/183 tests), and `build`
- `cargo audit --file Cargo.lock`: exit 0 with four allowed warnings (`chrono`, `paste`, and two transitive `lru` unsound advisories)
- `cargo deny --locked check all`: exit 0; advisories/bans/licenses/sources pass with existing feature warnings

Manual file-backed CLI lifecycle passed:

- init fixture creation and initial authenticated key verification;
- passphrase rewrap with verified `passphrase-rewrap-not-key-rotation` receipt;
- protected copy with verified `protected-copy-same-database-authority` receipt;
- v2 share-key creation with verified `whole-database-share-key-one-time-bootstrap` receipt;
- `security verify` reporting catalog, one vault, and exact revision-anchor verification at database revision 2;
- `security status` returning redacted structural metadata;
- key/recovery/copy/share/anchor files observed owner-only mode `0600` on macOS.

Performance evidence is intentionally modest: two release-binary `security verify` invocations measured roughly 0.633 s cold and 0.095 s warm on this host. These are coarse wall-clock observations, not benchmark certification or cross-platform performance evidence.


### Final post-remediation gate snapshot

Passed after all security-review remediations on macOS arm64:

- `cargo fmt --all -- --check`
- `cargo check --locked --all-targets`
- `cargo clippy --locked --all-targets -- -D warnings` with zero warnings
- `python3 -B scripts/check-module-boundaries.py`
- `python3 -B scripts/check-docs.py`
- `cargo test --locked`: 334 lib tests, 14 CLI black-box tests, and 2 organization-parity tests passed; one live MongoDB test remains ignored
- `git diff --check`
- `cargo build --locked --release`

Frontend evidence remains the previously recorded typecheck/lint/test/build pass because this remediation round changed no frontend file. Dependency-audit evidence remains the previously recorded `cargo audit`/`cargo deny` exit-0-with-warnings snapshot because this round changed no dependency.

## Adversarial and compatibility evidence

Passing suite coverage now includes strict armor grammar/bounds, canonical encoding rejection, malicious KDF metadata rejection before derivation, real-crypto wrong-passphrase/tamper/binding cases, malformed authenticated v2 payload/bootstrap schemas, owner-key database/slot binding authentication, revision rollback/fork/non-exact vault-set rejection, v2 bootstrap cross-database rejection, one-time bootstrap consumption, wrong-passphrase failure without partial verification, protected-copy overwrite conflict behavior, and plaintext-canary scans of results/errors.

Legacy fixture tests use authoritative pinned legacy-generated artifacts and prove byte-compatible opening/reserialization for the covered owner/recovery fixture family. This is not exhaustive legacy vector coverage.

## Important semantic decisions

- Passphrase change is **not** root-key rotation and does not revoke previously copied keys.
- A protected owner-key copy carries the same whole-database authority.
- A v2 share key grants whole-database access to matching snapshots only; it is not scoped sharing or revocation-capable identity.
- Strict armor/header-order failures can be distinguishable from authenticated-decryption failures internally. This is a deliberate hardening/debuggability trade-off currently documented, but it has not received final independent approval against legacy uniform-failure expectations.
- Store commit and anchor publication are not one distributed transaction; ambiguity is explicit and runtime state invalidates on post-commit anchor failure.


## Security-review remediation round completed locally

After the independent review, the following additional controls were implemented and locally evidenced:

- `create_vault_transactional` and `update_database` now hold `<data>.lock` across file-container read/check/publish.
- Credential and vault mutations hold `<data-file>.transition.lock` across commit plus anchor publication; onboarding uses the same transition rendezvous without deadlocking inner storage locks.
- First-use share bootstrap re-reads database/vault state inside the transition lock and requires exact logical equality before anchor healing/consumption.
- Vault removal revalidates final/active/default/confirmation/revision predicates inside the serialized mutation section.
- Protected-key overwrite accepts only owner-only version-1 owner-key armor bound to the same database; vault/anchor overwrite regression preserves bytes.
- Key rewrap/copy/share acquire database transition locks; copy/share destinations use destination-scoped cooperating-process locks.
- Onboarding registry publication, profile mutations, and default-vault updates rendezvous on `profiles.json.lock`.
- Zero-length pre-metadata crash-window lock files are adoptable; malformed non-empty locks remain busy.
- Onboarding collision validation includes both `<data>.lock` and `<data>.transition.lock`.

Targeted regression evidence passing individually includes protected-copy overwrite rejection, first-share bootstrap under a held transition lock, payload mutation under a held transition lock, vault-removal stale active/confirmation revalidation, registry default update under a held registry lock, file-store mutation locking, concurrent vault creation survival, and zero-length lock adoption.


## Final focused security-review result

The final read-only re-review concluded:

- vault-removal stale predicates are fixed for cooperating processes;
- bootstrap pre-lock snapshot acceptance is fixed for file-backed storage;
- registry split writers are serialized;
- no new critical/high deadlock or correctness issue was visible in the inspected scope.

Residual low-risk items explicitly remain: the microseconds-scale pre-flock lock-adoption race and a stale default-vault write if removal interposes between catalog resolution and registry update. Both fail closed or affect availability rather than releasing plaintext.

The CLI incomplete-installation gate was also corrected after full black-box evidence: lock-only remnants are retryable because initialization itself adopts dead-owner locks and fails closed on live holders; partial protected artifacts remain manual-inspection-only.


## Unified authentication lifecycle update

Implemented after the initial Feature 10/11 checkpoint: shared recovery-authenticated owner-key replacement; public CLI `auth status|verify|change-passphrase|recover`; hidden `recovery use` fail-closed unsupported legacy flags; TUI pre-launch file-backed recovery; desktop `key_recovery_reset` IPC/React dialog; master minimum 8 bytes and recovery minimum 16 bytes; black-box CLI recovery evidence and frontend recovery-client tests. Security review then found and this tree remediates recovery-slot revision equality lockout, conservative post-commit ambiguity classification, and Mongo override lock-rendezvous mismatch. Remaining non-evidence: transaction-capable MongoDB recovery reset, interactive/in-app TUI recovery, production embedded-webview behavior, Windows/Linux, sustained fuzzing, and automated live cross-interface parity.

## Known limitations/non-evidence

- No transaction-capable MongoDB integration evidence. `127.0.0.1:27017` was unavailable and the live replica-set test remains ignored without `KAVRIX_MONGOD`; MongoDB behavior must not be claimed verified.
- No scripted or human interactive PTY evidence for Ratatui security workflows.
- No production embedded-webview, visual/accessibility, packaging/installer, native-picker, Windows, or Linux evidence.
- No true cargo-fuzz target/corpus-duration evidence. Current adversarial tests are strong deterministic negative coverage, not sustained fuzzing.
- No automated operation-parity harness executing identical live requests across CLI/TUI/desktop.
- Independent security review and a focused re-review are complete. The re-review confirmed the vault-removal, file-backed bootstrap, and registry-writer remediations for cooperating processes and found no new critical/high issue. Low residual items are a narrow pre-flock lock-adoption race and stale default-vault availability write; MongoDB cross-key/cross-host locking and non-cooperating same-user writers remain non-claims.
- Cooperating-process transition locking is implemented for file-backed runtime mutations, share bootstrap reconciliation, key rewrap/copy/share, and registry updates. Exact legacy lock parity is not proven. MongoDB locking remains key-file-scoped rather than database-scoped, so cross-key-file MongoDB concurrency is not claimed.
- Recovery-authenticated owner-key replacement is now implemented through `KeyService::reset_passphrase_with_recovery`; portable `cvk1_`/`cvr1_` copy-string workflows and standalone recovery-kit maintenance remain deferred.
- Dependency warnings (`lru` unsound advisories, unmaintained transitive crates, default-feature warnings) require release triage.
- Desktop frontend bundle retains a >500 kB chunk warning; not a security proof.
- No claims of protection against same-user malware, privileged compromise, memory inspection, keyloggers, screen/clipboard capture, swap/crash artifacts, or malicious authorized child processes.

## Required follow-up before calling Feature 10/11 complete

1. Decide whether the two low residual lock/default-vault availability races require further hardening; no critical/high review finding remains open in the inspected scope.
2. Run real transaction-capable MongoDB lifecycle/adversarial integration evidence, including bootstrap and anchor behavior.
3. Add scripted interactive TUI evidence and production desktop webview evidence; then evaluate visual/accessibility claims separately.
4. Add sustained fuzz/property-style corpus evidence for armor, envelopes, anchors, and v2 bootstrap parsing, within repository architecture constraints.
5. Build an automated cross-interface parity matrix for status/verify/rewrap/copy/share where interfaces support the same operation.
6. Produce native Windows/Linux evidence or explicitly retain those platforms unsupported.
7. Triage dependency audit/deny warnings and measure performance/resource behavior on realistic and constrained hardware.
8. Reconcile remaining legacy compatibility vectors (`cvk1_`/`cvr1_`, share rows, CLI output shapes) and unresolved uniform-error-shape decisions.
9. Re-run every gate after any remediation and update `docs/engineering/validation-evidence.md` with exact evidence boundaries.

## Working notes

The chronological checkpoint log remains in `.devin/agents/handoffs/feature-10-11-working-notes.md`. This file is the authoritative current implementation/evidence boundary for Feature 10/11.
