# Key hierarchy

**Status:** implemented relationships match the database-container compatibility design; full owner replacement and root rotation are excluded.

## Logical hierarchy

```text
Master passphrase
  -> Argon2id-derived wrapping key
    -> protected owner/share portable key
      -> Database Root Key
        -> catalog encryption/authentication material
        -> vault key-wrapping material
        -> revision-anchor authentication material
          -> independent Vault Root Keys
```

The database root key is generated from the OS CSPRNG at initialization. Every vault root key is independently generated from the OS CSPRNG. Vault compromise does not expose a sibling-vault derivation path because sibling vault keys are random independent values protected by the database root rather than children of another vault key.

## Binding

Key files bind exact database and slot identifiers in authenticated associated data. Database and vault ciphertexts bind identities, revisions, schema/crypto versions, and security metadata digests through binary length-prefixed AAD. Cross-database and cross-vault substitution therefore fails authentication or exact state verification.

## User visibility

Users manage protected key files, not raw internal keys. Database root, vault root, catalog, wrapping, and anchor authentication keys are internal implementation material and are never exposed through ordinary status, inspection, export, copy, debug, logging, or IPC surfaces.
