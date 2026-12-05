# Onboarding contract

**Feature ID:** `KAV-ONB-001`  
**Status:** implementation contract for the Rust onboarding engine, CLI, and desktop IPC adapters

## Ownership

`modules::onboarding::OnboardingService` owns onboarding validation, initialization orchestration, verification, incomplete-setup inspection, and sanitized progress events. CLI and desktop adapters collect input and render output only. Concrete cryptography, protected-file, storage, locking, and platform adapters live in `infrastructure` and are wired only in `bootstrap`.

The onboarding engine coordinates the database, vault, recovery, profile/configuration, cryptography, protected-filesystem, locking, and storage boundaries. It must not implement primitive cryptography or duplicate feature validation.

## Shared operation names

The following operation names are stable for application-service and desktop IPC use. CLI flags may adapt them but may not change business semantics.

| Operation | Purpose | Secret input |
| --- | --- | --- |
| `onboarding_status` | detect configured/incomplete installations | none |
| `onboarding_defaults` | return platform-specific non-secret defaults | none |
| `onboarding_validate_storage` | validate storage type, names, paths, TLS policy | MongoDB URI only in the secret-bearing request field |
| `onboarding_test_connection` | connect, ping, and prove transaction capability | MongoDB URI only in the secret-bearing request field |
| `onboarding_generate_passphrase` | generate a passphrase embedding one 8-character reference word in cryptographically random characters | reference word and requested length |
| `onboarding_validate_passphrase` | validate passphrase policy, confirmation, and strength | passphrase and confirmation |
| `onboarding_validate_vault` | validate first-vault metadata | none |
| `onboarding_validate_recovery` | validate recovery destination, independent passphrase, and master/recovery separation | master passphrase, recovery passphrase, and recovery confirmation |
| `onboarding_preview` | validate every input and return a sanitized initialization plan | passphrases and MongoDB URI only as needed for validation |
| `onboarding_initialize` | execute and verify initialization, emitting sanitized progress | master passphrase, recovery passphrase, optional MongoDB URI |
| `onboarding_inspect_incomplete` | inspect retained partial artifacts and produce recovery guidance | optional in-memory MongoDB URI only when server-side MongoDB inspection is requested |

## Core types

### Storage configuration

- `local`: encrypted local container. Required non-secret fields: `dataFile`.
- `mongodb`: user-managed zero-knowledge MongoDB. Required non-secret fields: `database`, `databaseCollection`, `vaultCollection`. The connection URI is secret input, never persisted, logged, included in errors, or stored in profile configuration. `allowInsecureTransport` defaults to `false` and may apply only to explicitly isolated non-local deployments; loopback/plaintext local development is documented separately by storage validation.

MongoDB database and collection names use `[A-Za-z0-9_-]`, database length 1–63, collection length 1–64. Local paths and profile IDs use the existing opaque identifier/protected-path validation rules.

### Initialization request

```text
InitializationRequest {
  profileId: opaque id, default "default"
  storage: local | mongodb
  keyFile: protected path
  recoveryFile: protected path
  vault: { name }
  masterPassphrase: secret
  masterPassphraseConfirmation: secret
  recoveryPassphrase: secret
  recoveryPassphraseConfirmation: secret
  mongoUri?: secret, only for mongodb
  configDir?: protected non-secret directory override (tests/advanced CLI)
}
```

No secret field may appear in a response, progress event, log, error, persistent configuration, LocalStorage, SessionStorage, or broad Tauri event.

### Sanitized initialization result

```text
InitializationResult {
  status: "completed"
  profileId
  databaseId
  vaultId
  storageType: "local" | "mongodb"
  storageLocation: local path or redacted MongoDB database/collection summary
  keyFile
  recoveryFile
  recoveryReady: true
  verification: {
    keyFileAuthenticated: true
    datastoreReadbackAuthenticated: true
    recoveryKitAuthenticated: true
    profileSelected: true
  }
}
```

`recoveryReady` and verification fields are not cosmetic. A completion result may be returned only after all mandatory checks pass.

### Sanitized preview plan

`onboarding_preview` performs the same side-effect-free structural validation as initialization input validation and returns a typed plan rather than interface-derived summaries:

```text
InitializationPreview {
  profileId
  storageType: "local" | "mongodb"
  storageLocation: local path or redacted MongoDB database/collection summary
  keyFile
  recoveryFile
  vaultName
}
```

The preview contains no passphrases, MongoDB URI, anchors, ciphertext metadata, or secret-bearing request state. It is not proof that concurrent occupancy cannot appear before initialization; initialization remains authoritative.

## Validation rules

1. Existing configured installations are never overwritten or forced through initialization. Explicit conflicting profile IDs, existing protected artifacts, or existing datastore files fail closed.
2. Master and recovery passphrases are independent, UTF-8, and one line. New master/authentication passphrases are 8–1,048,576 bytes; recovery-kit passphrases remain stronger at 16–1,048,576 bytes. Each must match its confirmation byte-for-byte. Strength feedback is advisory and never weakens the minimum. The two passphrases must not be equal.
3. Vault names are trimmed, terminal-safe, 1–256 bytes, and default to `Personal`.
4. Database, key-file, recovery-kit, revision-anchor, lock, registry, and temporary publication destinations must be distinct after canonical lexical resolution and conservative case folding.
5. Protected files require owner-only creation, strict type/link/permission validation, bounded reads, and atomic same-directory publication where the platform supports rename semantics.
6. MongoDB initialization requires a real connection, ping, and transaction-capable deployment evidence before initialization. TLS policy is validated before connecting; TLS-validation bypasses (`tlsInsecure`, `tlsAllowInvalidHostnames`, invalid-certificate acceptance) are always rejected, and insecure remote transport requires explicit operator opt-in. After connectivity proof and before the first mutation, the target database and vault collections undergo a bounded secret-free occupancy scan; any observed valid or malformed record fails closed as `existing-installation`.
7. Initialization is cross-process serialized by an initialization lock. Duplicate or concurrent requests fail rather than overwriting or merging state.

## Initialization lifecycle

Progress stages are sanitized and use exactly these stable stage identifiers:

1. `validating-configuration`
2. `preparing-protected-storage`
3. `generating-encryption-keys`
4. `creating-owner-key`
5. `creating-encrypted-database`
6. `creating-vault`
7. `preparing-recovery-kit`
8. `verifying-initialization`
9. `publishing-configuration`
10. `completing-setup`

The engine checks cancellation only at stage boundaries. Cancellation is safe before protected publication; after publication begins the operation either completes the current publication boundary or reports `ambiguous`/`incomplete` with reconciliation guidance. It never deletes pre-existing user data.

## Initialization sequence

1. Validate inputs and destinations.
2. Acquire the cross-process initialization lock.
3. Generate cryptographic material with OS randomness.
4. Create the protected owner key file from a new portable key and master passphrase.
5. Create the encrypted database container and catalog bound to the owner key slot.
6. Create the first independently rooted vault and publish the catalog/vault mutation using the store transaction boundary.
7. Create the recovery slot and independently protected recovery kit.
8. Read back and authenticate the owner key file, database catalog, vault payload, and recovery kit using their independent passphrases/keys.
9. Write/transition the protected non-secret profile registry only after verification.
10. Select the initialized profile and default vault and return the verified result.

When a storage backend cannot provide one cross-record transaction, the exact publication boundary and ambiguity behavior must be documented and tested. Initialization does not claim multi-file/database atomicity.

## Failure and incomplete setup

Failure responses use typed categories: `validation`, `existing-installation`, `unsafe-destination`, `connection`, `unsupported-storage`, `authentication`, `cancelled`, `conflict`, `incomplete`, `ambiguous`, `storage`, and `internal`.

After failure, the engine preserves enough protected state for diagnosis and never silently deletes existing user data. `onboarding_inspect_incomplete` accepts non-secret artifact-location hints (`profileId`, storage metadata, owner-key path, recovery-kit path, and optional config directory). It never accepts passphrases or key material. For local-file storage those hints are sufficient. For MongoDB storage, truthful server-side inspection requires the deployment URI as an optional secret input; when supplied it is used in memory only for that inspection and is never persisted, logged, emitted, returned, or included in diagnostics. If the URI is absent, the operation must report MongoDB server state as unknown rather than inferring safety. It reports actual artifact paths, occupant kind, a tri-state secret-free structural `consistency` value (`consistent`, `inconsistent`, or `unknown`), profile-registration consistency, whether retry is safe, and exact non-destructive recovery guidance. Structural consistency compares strict database identifiers, key-slot identifiers, catalog revisions/digests, and vault heads that are visible without secrets; it never uses the misleading label `bound`, does not decrypt or authenticate artifacts, and does not prove passphrase or key correctness. A coherent retained partial state is therefore not automatically retry-safe at the same destinations: occupied destinations intentionally fail closed. `retrySafe` is true only when inspection finds no installation artifacts, profile registration, or lock/staging evidence at the supplied locations. Automatic cleanup may remove only artifacts conclusively created by the failed initialization before their first external publication boundary; ambiguity is always treated as retained state. A registered profile with all expected structurally consistent protected artifacts is reported as having no incomplete-setup evidence, while partial/mismatched state is incomplete or ambiguous.

## Interface parity

Equivalent requests must produce equivalent validation and initialization outcomes in CLI and desktop. Interface adapters may differ only in interaction mechanics, rendering, navigation, and progress display. Convenience frontend validation is non-authoritative and may exist only to improve form feedback.

## Desktop IPC transport

Tauri command names match the operation names above. Transport DTOs use camelCase JSON. Secret fields are accepted only in the exact typed request payload for the operation that needs them, are moved into zeroizing Rust types as soon as practical, and are never returned. Secret-bearing request structs do not expose `Debug` output, and transport structs reject unknown fields. `onboarding_initialize` additionally requires a non-secret transport `operationId` generated by the invoking webview. It is ASCII alphanumeric/`-`/`_`, 8–128 bytes, is not part of the shared business initialization request, and correlates progress only for that invocation. `onboarding_preview` uses the same transport shape but does not require `operationId` because it emits no progress. Desktop preview and initialization reject any `configDir` override with a typed validation failure; desktop onboarding always uses platform-default configuration locations. Initialization progress uses narrow `onboarding://progress` events whose payload contains exactly `operationId`, `stage`, `index`, `total`, and a static sanitized message. The frontend ignores events for other operation identifiers and rejects malformed or extra-key payloads. Error responses carry kebab-case typed categories (`validation`, `existing-installation`, `unsafe-destination`, `connection`, `unsupported-storage`, `authentication`, `cancelled`, `conflict`, `incomplete`, `ambiguous`, `storage`, `internal`) plus upper-snake machine codes and sanitized messages.

## CLI contract additions

Interactive `kavrix init` implements the same seven-step workflow. Non-interactive `--json --non-interactive` (or legacy `--json` non-TTY) reads exact newline stdin frames. For the database-container flow frames are:

```text
passphrase
passphrase-confirm
recovery-passphrase
recovery-passphrase-confirm
```

For MongoDB, one initial `mongodb-url` frame is prepended when `--database-url-stdin` is set; non-interactive MongoDB onboarding without `--database-url-stdin` is rejected as a usage error because no approved secret input channel exists for the URI. Frames are strict UTF-8 lines, CR/LF normalized, at most 1 MiB each and at most 5 frames for onboarding.

The CLI storage-validation step performs the live connectivity probe when a MongoDB URI is present, so unreachable deployments fail at validation time with a typed `connection` category rather than only at initialization; transaction-capability proof remains an initialization-time engine gate. On Unix, the CLI installs first-signal SIGINT/SIGTERM cancellation immediately before artifact-producing initialization begins; cancellation is consumed at engine stage boundaries and a repeated termination signal remains a conventional abrupt exit.
