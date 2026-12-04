# Initialization security

**Feature:** `KAV-ONB-001`  
**Status:** security contract for implementation and review

## Trust boundaries

Initialization crosses four trust boundaries:

1. terminal or webview input into the Rust process;
2. Rust memory into protected local files;
3. Rust memory into local-file or MongoDB encrypted storage;
4. non-secret routing metadata into the profile registry.

The terminal/webview is hostile for output and only conditionally trusted for input. MongoDB is zero-knowledge storage and must never receive plaintext credentials, portable keys, passphrases, recovery keys, or decryption material. The profile registry is non-secret configuration and must never contain a MongoDB URI or secret material.

## Secret input and lifetime

Master and recovery passphrases are accepted only through masked interactive input or documented protected stdin frames. They are never command-line arguments. MongoDB URIs are accepted through the same protected channels rather than ordinary persistent configuration.

Rust uses explicit zeroizing secret containers where practical. Database/vault root keys are carried in zeroizing fixed-size ownership wrappers at service verification boundaries rather than returned as ordinary unzeroed arrays. The CLI preview boundary may create explicit independently zeroized short-lived secret copies because the interactive/non-interactive adapter must retain the original request for the subsequent initialization call; this is a documented residual-copy boundary, not a persistence channel. JavaScript/webview residual copies cannot be fully erased because of browser/runtime allocation behavior; the desktop implementation therefore minimizes lifetime, avoids persistence/autocomplete, clears references after submission, and documents this limitation rather than claiming perfect memory erasure.

No secret is written to stdout, stderr, logs, analytics, crash reports, terminal titles, browser storage, Tauri broad events, persistent React state, or error envelopes.

## Cryptographic requirements

Initialization uses reviewed implementations of:

- XChaCha20-Poly1305-IETF with 32-byte keys, 24-byte nonces, and 16-byte authentication tags;
- Argon2id passphrase derivation with at least 65,536 KiB memory, 3 passes, parallelism 4, a 16-byte salt, and 32-byte output;
- HKDF-SHA-256 domain-separated wrapping;
- HMAC-SHA-256 revision-anchor authentication;
- SHA-256 canonical digests;
- operating-system secure randomness.

New artifacts target the legacy versioned authenticated formats and strict AAD binding documented in `docs/security/cryptographic-formats.md`. Any intentional format deviation must be explicit, versioned, documented, and never represented as byte-compatible.

## File-system protection

Protected artifacts include the local encrypted database container, owner key file, recovery kit, revision anchors, lock files, temporary publication files, and the profile registry where its integrity affects initialization. The protected filesystem adapter must enforce:

- owner-only permissions created atomically from the start where the platform supports them;
- regular-file type validation;
- symlink/hard-link resistance within platform capability;
- parent-directory validation;
- bounded file sizes;
- distinct canonical destinations;
- no silent overwrite;
- same-directory temporary publication and atomic rename where supported;
- conservative behavior when permissions or ownership cannot be proven.

POSIX mode evidence does not prove Windows ACL correctness. Until native owner-only ACL validation is implemented and evidenced, non-Unix protected-filesystem and lock acquisition paths fail closed rather than treating unvalidated files as protected. Windows ACL claims require native Windows evidence.

## Existing-installation protection

Initialization checks configured profile state, explicit profile collisions, occupied protected destinations, existing owner keys, existing encrypted database containers, and relevant datastore records before generating or publishing state. Existing user data is never overwritten or deleted automatically.

## Locking and concurrency

A cross-process initialization lock prevents concurrent CLI and desktop initialization from interleaving publication. Lock acquisition failure is a conflict, not a silent wait forever. On Unix the lock file is protected by an OS advisory `flock`; stale-lock adoption first acquires the flock for the existing inode and then performs strict metadata/dead-owner validation, so concurrent adopters cannot delete a live replacement lock. Malformed, foreign, oversized, flock-held, or live-holder locks are never adopted. Black-box evidence covers a SIGKILLed CLI initializer leaving the lock and a later initializer reconciling it successfully.

## Storage security

### Local storage

The local database file is encrypted before publication. Temporary cleartext container assembly exists only in memory. File permissions and replacement behavior are validated.

### MongoDB storage

MongoDB receives only encrypted envelopes and routing metadata. Connection establishment validates the URI shape and transport policy. Remote plaintext transport is rejected unless an explicit insecure opt-in is present; loopback development behavior is narrowly documented. Connectivity testing must prove transaction capability before initialization rather than assuming it from a successful ping.

MongoDB errors and URI host/user information can contain credentials or internal topology. Responses therefore expose only typed categories and safe redacted summaries. Server-side incomplete inspection may use the operator-supplied URI once in memory, performs a bounded secret-free structural scan, and reports explicit unknown states when the URI or database identity is absent, when identities conflict, or when the server is inaccessible. It never persists, returns, logs, or emits the URI and never decrypts server records.

## Verification-before-completion

Completion requires successful authentication/readback of:

- owner key file and portable key binding;
- encrypted database catalog;
- first vault payload and catalog membership;
- recovery kit and independent recovery key;
- profile registry binding/selection.

A wrong passphrase, tampered file, digest mismatch, missing vault/catalog binding, or registry mismatch fails closed. Initialization output must not say setup completed if any mandatory verification fails.

## Failure handling and cleanup

Initialization is a staged stateful operation. Failure handling preserves forensic recovery options and avoids destructive behavior:

- artifacts conclusively created by the failed initialization before datastore mutation may be cleaned up;
- after datastore mutation begins, owner key material, recovery material, anchors, and datastore state are retained together rather than deleting the only material that can open a partially initialized encrypted database;
- pre-existing artifacts are never deleted;
- uncertain storage/file publication is treated as potentially valid protected state;
- incomplete/ambiguous outcomes include non-destructive user guidance;
- cleanup errors are secondary and must not hide the root cause.

## Cancellation

Cancellation is stage-boundary reconciliation, not a guarantee that an in-flight cryptographic, filesystem, or network operation can be interrupted. Unix CLI initialization installs first-signal SIGINT/SIGTERM cancellation only immediately before artifact-producing initialization; the first signal is consumed at the next safe checkpoint, while a repeated termination signal remains a conventional abrupt operator escape. Desktop cancellation is operation-bound and concurrent initialization is rejected. Cancellation after datastore mutation retains owner key material and encrypted datastore state together and reports incomplete/ambiguous reconciliation rather than falsely claiming cleanup.

## Progress and error sanitization

Progress events use static stage messages. Desktop progress additionally carries a non-secret operation identifier generated for one initialization invocation; it is ASCII alphanumeric/`-`/`_`, 8–128 bytes, and is used only for correlation. Error responses use typed codes and sanitized human messages. They do not interpolate secrets, raw driver error text, ciphertext, keys, passphrases, or unvalidated filesystem contents. Terminal output additionally passes through control-character sanitization.

## Explicit non-claims

Kavrix initialization does not claim protection against privileged host compromise, same-user memory inspection, keyloggers, screen capture, clipboard capture, malicious browsers/webviews, malicious authorized child processes, or loss of all unlock and recovery material. A strong passphrase improves resistance to offline guessing but does not guarantee protection against every attack.
