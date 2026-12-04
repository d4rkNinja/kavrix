# Credential security posture

## Authorization boundary

Every credential operation runs inside `CredentialService`'s invocation-scoped unlock. `unlock` re-reads the profile registry, opens the passphrase-protected owner key file, verifies the database owner slot, authenticates the vault catalog, and opens the vault payload — storing only `{profile_id, database_id, vault_id, database_root, vault_root, routing}` in a `Mutex` on the service instance. There is no global session, no OS-keychain claim, and no persisted session token.

Every subsequent operation re-reads and re-authenticates authoritative storage (`authenticated_payload`): the database and vault documents are re-loaded, catalog and payload digests re-verified, and the re-derived vault root is constant-time compared against the unlocked state before any plaintext projection is used.

## Encryption at rest

Credential fields are stored inside the vault payload, which is sealed under the per-vault root key (`vault_seal`/`vault_open`) whose wrap is bound to the database root. MongoDB remains zero-knowledge — store adapters are structurally unable to decrypt records. Secret values live only inside the encrypted payload; metadata projections (`CredentialSummary`, `CredentialField`/`FieldValueState`) carry no plaintext.

## Fail-closed behavior

- Ambiguous or malformed references, corrupt ciphertext, invalid revisions, cross-vault requests, and integrity failures produce typed `CredentialError`s — never partial data.
- File-store compare-and-write operations use expected-revision optimistic concurrency inside a cooperating-process `<data-file>.lock` flock held for the whole storage read/check/publish sequence on Unix. Runtime mutations additionally hold `<data-file>.transition.lock` across the revisioned commit and anchor publication; an ambiguous update result locks the service state rather than risking a split write. On non-Unix platforms lock acquisition is unsupported and file-backed mutation fails closed as a storage-class error.
- Without a clipboard port, `copy_field` fails `Unsupported` rather than printing the secret.
- User-defined template persistence fails `UnsupportedTemplatePersistence`; nothing fabricates a success.

## Secret handling

- `SecretString`/`SecretBytes` zeroize on drop; `Debug` is redacted across every secret-bearing type (`UnlockRequest`, `CreateCredentialRequest`, `RevealedFieldValue`, `UnlockedState`, `StorageRouting`).
- Secret input is limited to masked prompts or the documented stdin-frame contract (`commands/init/frames.rs` reader — strict UTF-8, CRLF-normalized, ≤1MiB/frame, ≤5 frames). Plaintext in CLI arguments is forbidden.
- `reveal_field`/`copy_field` evaluate `copyPolicy` before decryption on every field, and `revealPolicy` on sensitive fields; `never` hard-denies and `confirm` requires explicit confirmation. The legacy wire schema requires `revealPolicy: never` on every non-sensitive field (a not-applicable encoding, not a deny), so enforcement is intentionally gated on `sensitive`.
- Terminal/desktop outputs sanitize control content; revealed plaintext is returned only through the explicit reveal operation — never inside lists, details, errors, logs, or audit records.

## Boundaries not claimed

The implementation does not claim protection against same-user host compromise, keyloggers, memory inspection, clipboard/screen capture, malicious authorized child processes, complete memory/swap/crash-artifact erasure, or physical secure deletion of historical ciphertext on SSDs. Clipboard clearing is best-effort and cannot undo exposure.

## Concurrency

Mutations serialize on the service `Mutex`, a revision-transition lock, and the store's expected-revision check; stale `expected_revision` values return `Conflict`. On Unix the file store additionally serializes cooperating processes through a `<data-file>.lock` flock (`LocalLocking`, `O_NOFOLLOW`, `0o600`, stale-lock adoption via owner pid) covering each storage read/check/write sequence. Credential payload and vault catalog mutations hold `<data-file>.transition.lock` across commit plus anchor publication. MongoDB mutations use the server transaction/revision predicate for storage atomicity and the key-file anchor transition lock for local anchor/bootstrap publication. Non-Unix platforms fail closed as unsupported rather than risking a lost update. Writers that bypass these locks are outside the cooperating-process guarantee but are detected when revision/digest re-verification observes their effects.
