# Key lifecycle architecture

**Status:** implemented owner/share lifecycle subset; recovery-slot replacement remains Feature 12 scope.

## Hierarchy

```text
master passphrase
  -> Argon2id wrapping key
    -> protected owner/share portable key
      -> database root key
        -> catalog encryption/digest authority
        -> independently wrapped vault root keys
        -> revision-anchor authentication key
```

Vault root keys are independently generated and wrapped under the database root. A vault key is not a user-manageable export object and is never revealed through CLI, TUI, or desktop contracts.

## Central owner

`src/modules/key/service.rs` is the single business owner for owner-key status, authenticated verification, passphrase rewrapping, protected copies, and whole-database share-key creation. It composes the shared crypto primitives, protected filesystem, zero-knowledge store factory, profile registry, database verification, and revision-anchor helpers.

## Operations

### Status

Read-only structural inspection. It reports file existence/protection, armor version, public binding, KDF parameters, anchor presence/protection, and warnings. It explicitly reports authentication as `not-run`; file existence is never verification.

### Verification

Verification authenticates the key file, owner slot, database binding, catalog, every vault envelope and digest, and exact revision-anchor equality. Wrong passphrases, malformed armor, binding mismatches, tampering, rollback/fork evidence, missing anchors, and unsafe files fail closed.

### Passphrase change

Passphrase change derives fresh salt/nonce protection and rewrites the same portable key in the same owner slot. It is rewrapping, not root-key rotation. Old independently copied key files are not globally revoked. Candidate armor is authenticated before protected replacement and the final file is read back and verified.

### Protected copy

A copy is another passphrase-protected representation of the same whole-database authority. It is not an independently revocable user identity. Destinations are protected, create-only unless explicit overwrite is requested, candidate-validated, read-back verified, and receive a matching authenticated revision anchor.

### Whole-database share key

Share keys use database-key armor version 2. They protect the same portable key plus a one-time canonical bootstrap snapshot. They grant whole-database access to the matching encrypted snapshot, not per-vault or per-credential sharing. First successful unlock creates the missing local anchor only when the bootstrap exactly equals the authenticated observed state, rewrites the key file with the bootstrap consumed, and subsequently verifies the created anchor.

## Exclusions

Owner replacement from recovery, recovery-slot creation/revocation, portable `cvk1_`/`cvr1_` copy-string formats, and root-key rotation are not implemented by this phase. They require the recovery and rotation specifications rather than superficial key replacement.
