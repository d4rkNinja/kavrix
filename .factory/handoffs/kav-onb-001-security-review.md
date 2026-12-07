# KAV-ONB-001 security review

**Review type:** read-only security review of the current uncommitted worktree  
**Reviewer scope:** cryptography, secret lifecycle, protected filesystem, locking, initialization cleanup/reconciliation, MongoDB zero-knowledge boundary, CLI stdin/output, Tauri IPC, frontend secret handling, event exposure, overwrite protection, and error sanitization  
**Primary authority:** `AGENTS.md`, `docs/security/initialization-security.md`, `docs/security/cryptographic-formats.md`, `docs/security/secret-lifecycle.md`, `docs/security/security-invariants.md`, `docs/security/threat-model.md`, `docs/security/trust-boundaries.md`, `docs/contracts/onboarding.md`, legacy `main` migration evidence  
**Implementation files changed by this review:** none  
**This report is the only file written.**

## Verification position

KAV-ONB-001 must **not** be marked security-verified in its current state. Several high-severity findings affect core initialization-security invariants: rollback protection is effectively absent/incompatible, recovery correctness is not proven and is legacy-incompatible, MongoDB transport/transaction policy is not enforced before mutation, initialization concurrency and registry replacement are unsafe, and destination overwrite protection is incomplete.

I did not rerun build/test gates because this was explicitly a read-only review. Existing `docs/engineering/validation-evidence.md` claims local CLI initialization passed on this host, but the same document correctly says MongoDB, Windows, desktop runtime, lint, and boundary gates remain unverified. Those claims do not close the findings below.

## Severity-ranked findings

### High — H1. Revision-anchor rollback protection is both byte-incompatible and unused

**Evidence**

* Rust derives the anchor key with HKDF info `"{domain}/key"` at `src/modules/database/factory.rs:334-343` and HMACs only `canonical_json(anchor_metadata)` at `factory.rs:344-349`.
* Legacy derives with HKDF info exactly `kavrix/database-revision-anchor/v1` (`main:packages/key-files/src/database-revision-anchor.ts:46-47,496-503`) and HMACs canonical JSON containing `{domain,format,version,...anchor}` (`main:.../database-revision-anchor.ts:489-493`).
* Legacy places the file at `<key-file>.database-anchor` (`main:.../database-revision-anchor.ts:131-135`); Rust uses `<key-file>.anchor` (`src/modules/onboarding/service.rs:210-212`).
* Rust writes the anchor at `service.rs:831-839`, but initialization verification at `service.rs:842-907` never reads it, verifies its HMAC, or compares it with the stored catalog/vault heads.
* `revision_anchor_parse` exists in `src/modules/database/documents.rs:411-444`, but there is no authenticated verification/rollback enforcement path.

**Impact.** Rollback/fork protection is not established even for the newly initialized artifact set. Produced anchors will not interoperate with legacy readers, and current readers do not use them anyway. This directly violates the initialization-security rollback/integrity objective.

**Required remediation.** Mechanically transcribe the legacy anchor KDF/message/path format, add known-answer vectors generated from legacy fixtures, authenticate the anchor during initialization verification, and implement a single trusted anchor transition/verification path before any completion or future mutation claim.

### High — H2. Recovery-slot construction is legacy-incompatible and recovery readiness is not actually proven

**Evidence**

* Rust inserts the recovery slot into revision 0 (`src/modules/database/factory.rs:200-228`) while legacy initial database construction has `recoverySlots: []` (`main:apps/cli/src/database-session.ts:1721-1735`).
* Rust binds the recovery wrap to revision 0 and the catalog digest (`factory.rs:176-198`). Legacy creates recovery at the next database revision and uses the dedicated recovery-slot metadata digest (`main:apps/cli/src/database-session.ts:1183-1199`).
* Rust slot ids use the generic `slot_` prefix (`factory.rs:115-117`); legacy recovery uses `recovery_` (`main:apps/cli/src/database-session.ts:1177`).
* `verify_readback` claims owner/recovery/catalog/vault verification in its comment (`factory.rs:369-372`) but only accepts the portable key (`factory.rs:373-378`) and never unwraps the recovery slot.
* Service verification only proves that the recovery kit decrypts to the generated recovery key (`service.rs:886-905`); it never proves that key unwraps the database root from the stored recovery slot. It nevertheless returns `recovery_ready: true` unconditionally (`service.rs:990-997`).

**Impact.** The recovery kit can appear verified while being unable to recover the database. The artifacts are also incompatible with legacy recovery-session expectations, undermining migration compatibility.

**Required remediation.** Transcribe the legacy recovery-slot advancement format exactly or document/implement an intentional incompatible vNext format with migration support. Verification must chain recovery kit → recovery key → stored recovery slot → database root → catalog/payload digest before `recoveryReady` is true.

### High — H3. MongoDB transport security is not enforced and `allow_insecure_transport` is ignored

**Evidence**

* `StorageSelection::MongoDb` carries `allow_insecure_transport` (`service.rs:78-83`), but validation explicitly ignores it (`service.rs:315-320`).
* Store construction receives only URI/database/collection names (`service.rs:753-760`; `src/modules/database/store.rs:83-89`).
* The production adapter passes the URI directly to `ClientOptions::parse` (`src/infrastructure/storage/mod.rs:390-394`) with no scheme/TLS validation or opt-in check.

**Impact.** A plain `mongodb://` deployment can be used without the documented explicit insecure-transport opt-in. Vault plaintext remains encrypted, but credentials embedded in the URI, connection metadata, routing metadata, ciphertext traffic, and infrastructure exposure cross an unauthenticated/unencrypted network path contrary to the stated transport policy.

**Required remediation.** Enforce TLS/localhost policy before client construction and probe. Reject insecure remote transport unless the explicit opt-in is present; test positive/negative cases.

### High — H4. MongoDB initialization mutates before proving connectivity and transaction capability, and revision-zero creation is outside the transaction

**Evidence**

* Initialization creates revision zero with `create_database` (`service.rs:762-764`) before starting the vault transaction (`service.rs:765-771`).
* No mandatory `probe_mongo`/ping/transaction-capability gate occurs in initialization before the first insert.
* `start_transaction` failure is mapped only after the revision-zero document may already exist (`src/infrastructure/storage/mod.rs:197-207`).
* The transaction-capability heuristic itself treats `isWritablePrimary == false` as capability evidence (`infrastructure/storage/mod.rs:344-347`), which is inverted/unsafe topology logic.
* Commit outcome is not distinguished for ambiguity: `commit_transaction` errors are flattened through `map_error` (`infrastructure/storage/mod.rs:233`), and `src/modules/onboarding/service.rs:1001-1017` maps them to ordinary storage/connection failures rather than ambiguity/retention guidance.

**Impact.** A standalone server can be left with a partial revision-zero database; an uncertain commit can be misclassified and trigger unsafe retry/cleanup assumptions. This violates the required transaction-capability proof and ambiguity handling.

**Required remediation.** Perform connectivity plus transaction-capability proof before any mutation, correct topology detection, treat unknown commit result as `Ambiguous` with non-destructive guidance, and define/test the exact revision-zero + vault atomic boundary.

### High — H5. AEAD context binding is not enforced by callers

**Evidence**

* `open_envelope` decrypts using whatever AAD is stored inside the envelope and only comments that callers validate binding fields afterwards (`src/modules/database/crypto.rs:251-264`).
* `verify_readback` does not compare envelope AAD database id, entity type/id, purpose, key version, revision, or metadata digest against independently expected values (`src/modules/database/factory.rs:388-412`); it only decrypts and compares recomputed content digests.
* Vault decryption has the same pattern through `vault_open` (`factory.rs:410-412`).

**Impact.** The format contains strong context fields, but decryption is not constrained to an expected context. This weakens domain separation against cross-position/cross-revision ciphertext transplantation and makes rollback/consistency dependent on other checks that are currently incomplete (notably the absent anchor check).

**Required remediation.** Make open APIs accept an expected AAD/context object, fail closed before/after authentication on any mismatch, and test catalog, slot, vault-root, and payload transplantation negative cases.

### High — H6. Initialization concurrency and profile-registry publication are unsafe

**Evidence**

* Locking is per local data file only (`service.rs:638-657`); MongoDB initialization has no lock, and there is no global/profile-registry initialization lock.
* Registry publication is a read-modify-write (`service.rs:933-977`). For an existing registry it calls `replace_owner_only_file` without any compare-and-swap or version check (`service.rs:971-976`).
* `replace_owner_only_file` delegates to publication with `create_only=false` (`src/infrastructure/filesystem/mod.rs:297-303`), and non-create publication renames over the target (`filesystem/mod.rs` publication path, lines 196-243). There is no occupancy or expected-content check.
* The registry conflict check occurs only near the end (`service.rs:933-940`), after expensive and persistent artifacts may already exist. Interface prechecks are not a service invariant.

**Impact.** Two concurrent initializations (different data files, any MongoDB initializations, or CLI/Desktop overlap) can lose profile entries, overwrite registry updates, and leave mutually inconsistent profiles/artifacts. This violates conflict and overwrite-protection requirements.

**Required remediation.** Introduce a single owner-only initialization/registry lock covering all storage types and registry mutation, check existing installation inside that lock before artifact creation, and implement compare-and-swap/validated replacement for the registry.

### High — H7. Protected replacement is unconditional overwrite, and incomplete initialization is misrepresented

**Evidence**

* `replace_owner_only_file` has no expected-existing-object validation and no protection against replacing attacker-placed or unrelated content (`src/infrastructure/filesystem/mod.rs:297-303`).
* Cleanup deletes only key/recovery/anchor paths, not the datastore artifact, on several failure paths (`service.rs:799-802,826-828,908-910,980-982`). This can strand encrypted data without the owner key while the occupied datastore blocks retry.
* Cancellation checks use plain `?` (`service.rs:658,674,697,840,912,984`), bypassing the failure cleanup/reconciliation path and returning `Cancelled` even after publication may have succeeded (`service.rs:980-989`).
* `onboarding_inspect_incomplete` in Tauri fabricates placeholder secrets and default local inputs (`src/infrastructure/ipc/tauri.rs:604-618`) and returns an empty artifact list regardless of actual state (`tauri.rs:619-625`). That is a fake/incomplete security operation presented as functional.
* Distinct-path validation checks only data/key/recovery equality (`service.rs:283-313`), not derived lock/anchor paths, the registry path, or publication temporaries as required.

**Impact.** Initialization can overwrite unrelated state, produce unrecoverable partial installations, report successful publication as cancellation/failure, and give false retry guidance. This violates `initialization-security.md` cleanup, ambiguity, and no-silent-overwrite rules.

**Required remediation.** Implement ownership-aware replacement semantics, complete collision validation including derived paths, phase-aware reconciliation with conservative retained-state guidance, truthful cancellation semantics, and a real artifact-inspection operation. Do not expose the current inspection endpoint as functional.

### High — H8. Non-Unix protected filesystem and lock behavior fail open

**Evidence**

* On non-Unix, every regular file is classified as `ProtectedFile` without ownership/ACL validation (`src/infrastructure/filesystem/mod.rs:134-137`).
* Read-time owner/mode validation is Unix-only (`filesystem/mod.rs:351-358`); directory ownership/writability validation is Unix-only (`filesystem/mod.rs:90-107`).
* On non-Unix, lock identity is always `None` (`src/infrastructure/locking/mod.rs:62-65`), and `still_mine` returns true merely when the path exists (`locking/mod.rs:67-71`), so guard drop can delete a foreign replacement lock.

**Impact.** Windows ACL and lock integrity claims are currently false. Existing validation evidence explicitly lacks native Windows evidence.

**Required remediation.** Implement native Windows ACL/owner checks and a non-deleting/identity-safe lock release design, or declare non-Unix unsupported and fail closed. Native Windows evidence is mandatory before parity claims.

### Medium — M1. Secret-key copies escape zeroizing containers

**Evidence**

* `b64key` copies `SecretBytes` into plain `[u8;32]` (`src/modules/database/factory.rs:41-45`). The database root and vault root copies (`factory.rs:121-123,235-237`) and readback copies (`factory.rs:393-410`) are not explicitly zeroized.
* Secret transport structs in Tauri derive `Debug` while containing passphrase/URI strings: `InitTransport` (`src/infrastructure/ipc/tauri.rs:141-155`), `ValidateStorageRequest` (`tauri.rs:262-267`), `TestConnectionRequest` (`tauri.rs:287-291`), `PassphraseRequest` (`tauri.rs:324-329`), and `RecoveryValidationRequest` (`tauri.rs:383-389`).

**Impact.** Root keys may remain in memory after the zeroizing source is dropped, and accidental debug/logging of IPC requests would disclose secrets. There is no evidence such logging currently occurs, so this is lifecycle noncompliance rather than a proven leak.

**Required remediation.** Use `Zeroizing<[u8;32]>`/secret types end-to-end, explicitly zeroize temporary arrays, and remove or redact `Debug` for every secret-bearing transport type. Document unavoidable serde/Tauri copies.

### Medium — M2. Desktop validation/inspection operations do not implement their contracts

**Evidence**

* `onboarding_validate_storage` accepts `mongo_uri` but ignores it (`src/infrastructure/ipc/tauri.rs:262-284`).
* `onboarding_validate_recovery` cannot compare recovery and master passphrases because its request omits the master secret (`tauri.rs:383-416`).
* `onboarding_status` ignores the supplied profile (`tauri.rs:73-99`).
* `onboarding_inspect_incomplete` is synthetic as described in H7.

**Impact.** Interface parity is weaker than final initialization validation. This is fail-closed for final equality because initialization revalidates, but it misleads the desktop flow and weakens early unsafe-input rejection.

### Medium — M3. Cryptographic formats lack authoritative legacy known-answer evidence

**Evidence**

* Tests exercise Rust round trips and primitive vectors, but no observed fixture proves byte equality with legacy-generated database documents, key files, recovery kits, anchors, or containers.
* `docs/security/cryptographic-formats.md` requires mechanical transcription and known-answer vectors.
* The owner-key armor and recovery-kit construction closely match the legacy source (`src/modules/database/keyfile.rs:119-175`; `src/modules/recovery/kit.rs:45-94`; compare legacy shown above), but this remains unproven byte compatibility.

**Required remediation.** Add committed legacy-generated vectors for every initialization artifact, including negative canonicalization cases and exact AAD/digest intermediate vectors.

### Medium — M4. Input contract gaps: passphrases may contain line breaks through IPC

`validate_passphrase` checks only byte length (`src/modules/onboarding/service.rs:169-177`). The contract requires one-line secret values. CLI frames structurally enforce line orientation, but desktop/IPC does not. This creates interface divergence and can make automation-unrepresentable passphrases. Reject CR/LF/NUL/control-structural input consistently while allowing legitimate Unicode.

### Medium — M5. Desktop capability surface is not explicitly least-privilege for onboarding commands

`desktop/capabilities/default.json` grants only `core:default` and no shell/fs/clipboard/network plugin access, which is good, but it does not explicitly enumerate the onboarding commands required by the interface contract. Verify Tauri v2 custom-command ACL semantics and explicitly allow only the required commands if supported; otherwise document the enforced mechanism with evidence.

### Low — L1. Machine error envelope is not fully control-safe for DEL/C1 in every path

`machine_message` flattens newline/carriage return but does not escape DEL/C1 (`src/core/errors.rs:8-18`). Backend errors routed through the init adapter are control-sanitized (`src/commands/init/backend.rs:226-255`), reducing current exploitability, but the shared envelope itself does not meet the broad control-safe invariant. Use the same sanitizer for all dynamic error text.

## Sound aspects observed

1. **Zero-knowledge storage shape is structurally sound.** File and MongoDB stores handle serialized encrypted database/vault documents only (`src/infrastructure/storage/mod.rs:1-13`). Profile registry entries store database/collection names and file paths, not MongoDB URIs or passphrases (`src/modules/onboarding/service.rs:941-962`).
2. **Cryptographic primitives are reviewed crates, not custom primitives.** XChaCha20-Poly1305, HKDF-SHA256, HMAC-SHA256, SHA-256, and Argon2id are behind a narrow trait with Argon2id bounds matching legacy policy. Keyfile/recovery derivation uses 65,536 KiB, 3 passes, 4 lanes, 16-byte salt, 32-byte output (`keyfile.rs:135-140`; `kit.rs:61-70`), matching legacy minimums.
3. **Owner-key and recovery-kit armor are careful.** They use strict size bounds, canonical forms, exact base64url lengths, AEAD binding to database/slot/derivation/nonce, single trailing LF, and no secret material in plaintext headers (`keyfile.rs`; `kit.rs`). This is directionally strong, subject to the missing known-answer evidence in M3.
4. **Interactive CLI secret entry is masked and not argv-based.** `dialoguer::Password` moves the returned string into `SecretString` without echo (`src/commands/init/terminal.rs:80-90`). Non-interactive input uses bounded exact newline frames, strict UTF-8, CR rejection/normalization, exact frame count, and error text that does not echo content (`src/commands/init/frames.rs`; `command.rs:228-243`).
5. **CLI output separation is largely correct.** Machine mode emits one JSON success document, does not interleave progress, redacts completion values, and blocks existing installations before consuming stdin frames (`command.rs:82-108,170-197`). Human prompts/progress go to stderr.
6. **Progress events are narrow.** Engine events expose only static stage identity/index/total (`service.rs:26-37,102-109`); Tauri messages are derived from the stage rather than user input (`src/infrastructure/ipc/tauri.rs:538-547`). The frontend strictly validates payload keys, stage names, lengths, integer bounds, and control characters (`desktop/frontend/src/features/onboarding/service.ts:539-578`).
7. **Frontend secret handling is comparatively disciplined.** Secrets are not persisted to local/session storage in the inspected code, are held only in React state, are omitted from review output, and are replaced with empty values in a `finally` path after initialization success or failure (`use-onboarding-flow.ts:544-570`; reducer `onboarding-flow-reducer.ts:442-472`). JavaScript string immutability remains an inherent residual-copy limitation, not a unique implementation defect.
8. **Frontend response validation is fail-closed.** Responses are shape-checked, bounded, control-stripped where appropriate, and scanned for secret-like keys before acceptance (`service.ts:156-186,392-445`). Initialization requires all verification booleans and `recoveryReady` true, avoiding accidental rendering of partial success.
9. **Desktop network/CSP posture is restrictive.** `desktop/tauri.conf.json` disables global Tauri, uses `connect-src ipc: http://ipc.localhost`, `object-src 'none'`, `frame-ancestors 'none'`, and `form-action 'none'`; capabilities grant no shell/filesystem/clipboard/remote-network plugins.
10. **ADR 0008 blocking behavior is respected at the IPC layer.** Potentially blocking validation/probing/initialization is dispatched through `spawn_blocking` rather than the async executor (`tauri.rs` throughout).
11. **Protected-file creation is directionally strong on Unix.** It uses owner-only creation modes, parent owner/mode checks, final symlink rejection, bounded reads, exclusive create through hard-link publication, write-sync, directory sync, and post-publication validation (`src/infrastructure/filesystem/mod.rs`).
12. **Lock failure direction is conservative on Unix.** Malformed, oversized, foreign-owned, live-pid, or ambiguous locks fail busy rather than being deleted (`src/infrastructure/locking/mod.rs:115-139`). This is sound apart from the cross-platform defect in H8 and inherent pid-reuse limitations.

## Required security evidence before verification

1. Legacy byte-vector fixtures for owner key, recovery kit, database revision zero/one, vault document, container, and anchor; include AAD/digest intermediate vectors.
2. Negative cryptographic tests for wrong context, transplanted envelope, rollback, forked equal revision, wrong recovery key/slot, corrupted armor/canonical form.
3. Real transaction-capable MongoDB integration evidence covering success, pre-probe rejection on standalone, connection/authentication failure, duplicate conflict, abort, and ambiguous commit classification.
4. Concurrency tests for CLI/CLI and service-level concurrent initialization, including distinct local files and MongoDB.
5. Hostile filesystem tests for symlinks, hard links, parent ownership/mode, path aliasing/case collisions, derived-path collisions, replacement overwrite, crash/staging residue, and cancellation at each stage boundary.
6. Native Windows ACL/process/locking evidence or explicit unsupported-platform fail-closed behavior.
7. Tauri runtime evidence for command ACLs, CSP, event scope, secret-bearing request redaction, cancellation behavior, and no plaintext secrets in responses/logs.
8. Reconciliation tests proving inspection truthfully distinguishes clean, safely retryable, ambiguous, and occupied states without destructive action.

## Residual risk statement

Even after remediation, JavaScript strings, terminal libraries, serde/Tauri deserialization, MongoDB driver internals, allocators, crash artifacts, swap, and same-user/privileged host compromise create unavoidable plaintext/ciphertext metadata exposure outside full programmatic control. These residual channels must be documented precisely; they are not a substitute for fixing the controllable zeroization, transport, rollback, recovery, overwrite, and concurrency defects above.
