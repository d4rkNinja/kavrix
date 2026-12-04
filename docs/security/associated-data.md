# Authenticated associated data

**Status:** centralized for supported database/key-file envelopes; all 121 legacy domain-like literals remain migration-critical reference data.

## Database binary AAD

Database AAD is fixed binary framing with a trailing format-version byte and length-prefixed fields. Schema v1 covers ids, revisions, key slots, vault counts, and database metadata digest. Schema v2/v3 adds crypto version. Vault payloads add vault identity, parent database revision, vault revision, crypto version, and payload digest. AAD construction is length-prefixed, deterministic, and not uncontrolled string concatenation.

## Key-file canonical AAD

Key-file AAD is canonical JSON with exact domain, format `database-key`, version 1 or 2, database id, key-slot id, protection string, and derivation serialization. Changing any authenticated value causes authentication failure.

## Compatibility caution

Mechanical extraction found 121 domain-like literals in legacy cryptographic/schema/key-file code. Exact `/v1` suffixes and trailing NUL bytes are permanent data. Examples include `credvault/portable-key-checksum/v1\0` and `kavrix/database-revision-anchor/v1`. Never normalize, trim, translate, or concatenate these values differently.
