# Data compatibility

Compatibility artifacts include legacy v2 vaults, database containers, profile registries, portable key files, recovery kits, share-key material, revision anchors, authorization-state sidecars, backups, structured exports, session-unlock files, and canonical JSON vectors.

## Hard requirements

- Read legacy authenticated formats exactly before writing/migrating.
- Preserve domain strings, encoding, nonce/tag sizes, canonical AAD, KDF/HKDF parameters, armor grammar, checksums, and schema versioning.
- Treat both `credvault/…` and `kavrix/…` domain families as permanent data.
- Structured payload v2 is a one-way compatibility boundary for older clients.
- Legacy flat names containing `/` are not automatically folder paths.
- Preserve stable IDs or create explicit migration mappings for policies/grants/history.

## Fixture requirement

Before freezing the Rust implementation, generate synthetic legacy fixtures: portable keys, flat vaults, database containers covering all field types/history/notes/metadata, backups, exports, recovery kits, authorization sidecars, profile registries, canonical vectors, and MongoDB document dumps with plaintext manifests. Fixtures must be synthetic.

## Explicit non-compatibilities

Do not preserve JavaScript memory-zeroization weakness, npm self-update, write-only `config.toml` as a required artifact, Ink internals, or stale alias comments. Rust may improve memory hygiene and packaging.
