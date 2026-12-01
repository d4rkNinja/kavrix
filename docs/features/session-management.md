# Session management

**Feature IDs:** `KAV-SESS-001` through `KAV-SESS-007`  
**Specification status:** target specification with evidence-bound implementation status

## Purpose and user problem

Users need convenient vault unlock through native OS credential stores without weakening recovery passphrases, while broker sessions remain distinct bounded authorization contexts.

## Existing implementation status

Legacy ships keychain-backed session unlock on Windows/macOS/Linux, session status/revocation/expiration, keychain probe behavior, and TUI idle/absolute lock behavior. Rust is scaffolded only.

## Proposed improvements

- Precisely define vault unlock lifetime, key destruction, idle/absolute timeout, cross-process revocation, and GUI close behavior.
- One conceptual session model with separate vault-unlock and broker-session types.

## User journeys

Enable OS-backed unlock; check status; unlock vault; idle/absolute timeout; explicitly lock/revoke; profile/key changes invalidate material; broker session expires independently.

## Business rules

- Vault unlock sessions and agent broker sessions are separate concepts.
- Wrapped key and sealed unlock material remain separate.
- Native credential stores are convenience protection, not absolute host-compromise protection.
- Passphrase access remains recovery fallback.
- Closing a GUI/TUI screen/window is not cryptographic locking.
- Profile/key/config changes require cleanup and invalidation.

## Domain entities

`UnlockSession`, `SessionId`, `SessionKind`, `SealedUnlockMaterial`, `WrappedVaultKey`, `IdleTimeout`, `AbsoluteTimeout`, `KeychainEntry`, `SessionStatus`, `Revocation`.

## Request and response contracts

Enable/status/unlock/lock/revoke/inspect. Requests include profile/vault identity, provider choice, timeout bounds. Responses expose safe status/expiry/provider metadata only; never keys, passphrases, or broker tokens.

## Validation rules and permissions

Validate provider availability, profile/vault binding, file permissions, sealed payload, expiry, revocation freshness, timeout bounds, keychain errors without oracle leakage, and cleanup. Unsupported platforms fail closed or omit the feature explicitly.

## CLI, TUI, and desktop interactions

- **CLI** — CLI: manages OS-unlock setup, status, unlock/lock/revocation, diagnostics, and script-safe non-interactive behavior.
- **TUI** — TUI: implements lock/timeout UX, unlock prompts, expiry visibility, and best-effort wiping of presentation-held secret material.
- **Desktop** — Desktop: implements explicit lock indicators, lifecycle cleanup, keychain-status explanation, and never treats window close as cryptographic locking.
## Service dependencies

Native keychain adapters, crypto/session envelope, protected filesystem, vault/key services, audit, platform process lifecycle, configuration.

## Edge cases and failure scenarios

Keychain unavailable/prompt denied, stale keychain after passphrase/key change, process crash before cleanup, concurrent revocation, clock changes, multiple OS users, Linux Secret Service variability, Windows/macOS provider differences, GUI close without lock.

## Compatibility considerations

Preserve pinned legacy behavior unless an explicit approved deviation/migration exists. Record command and data deviations in the migration matrices.

## Acceptance criteria

- One shared Rust service owns business behavior.
- Required positive/negative/security/concurrency/interface evidence exists before verification.
- Interface adapters share validation, authorization, transactions, cryptography, and audit outcomes.
- Feature status, contracts, matrices, and validation evidence are updated with implementation.

## Test scenarios

Use synthetic secrets and isolated/disposable infrastructure. Include malformed input, tampering, authorization denial, expiration/revocation/conflict, cancellation, bounds, redaction/plaintext-canary, migration/compatibility, and real-platform integration tests appropriate to the feature.
