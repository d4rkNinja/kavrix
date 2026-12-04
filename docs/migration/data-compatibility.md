# Data compatibility

Compatibility artifacts include legacy v2 vaults, database containers, profile registries, portable key files, recovery kits, share-key material, revision anchors, authorization-state sidecars, backups, structured exports, session-unlock files, and canonical JSON vectors.

## Hard requirements

- Read legacy authenticated formats exactly before writing/migrating.
- Preserve domain strings, encoding, nonce/tag sizes, canonical AAD, KDF/HKDF parameters, armor grammar, checksums, and schema versioning.
- Treat both `credvault/…` and `kavrix/…` domain families as permanent data.
- Structured payload v2 is a one-way compatibility boundary for older clients.
- Structured payload version 3 is the additive organization extension (folders, managed tag definitions, secure notes, item `folderId`/`tagIds` associations, and the `organizationMigration` marker). Any payload carrying organization data requires version 3; vaults without organization data remain valid at versions 1–3. The strict schema accepts versions 1–3; organization data below version 3 is malformed and fails closed. Older clients that enforce lower payload versions cannot read vaults after organization data exists — including after `migrate apply` — so applying the organization migration is a one-way door for those clients. No downgrade writer exists.
- Legacy flat names containing `/` are not automatically folder paths.
- Preserve stable IDs or create explicit migration mappings for policies/grants/history.

## Fixture requirement

A first synthetic legacy-generated onboarding fixture family exists under `compat/fixtures/onb001` and covers the KAV-ONB-001 owner key, recovery kit, revisioned containers, plaintext catalog/vault payloads, and revision anchors. Before freezing the Rust implementation, the broader corpus is still required: portable keys beyond onboarding, flat vaults, database containers covering all field types/history/notes/metadata, backups, exports, authorization sidecars, profile registries, canonical vectors, and MongoDB document dumps with plaintext manifests. Fixtures must be synthetic.

## Explicit non-compatibilities

Do not preserve JavaScript memory-zeroization weakness, npm self-update, write-only `config.toml` as a required artifact, Ink internals, or stale alias comments. Rust may improve memory hygiene and packaging.

## Observed onboarding data deviations

These deviations are visible in the current KAV-ONB-001 implementation and mirror `docs/migration/command-compatibility.md`. They are not yet approved permanent decisions and no fixture evidence covers them:

1. **Profile registry artifact.** Legacy uses a protected `datastore-profiles.json` (schema version 1 readable, mutations publishing version 2, up to 64 profiles). The Rust onboarding writes `profiles.json` with its own version-2 schema (`version`/`current`/`profiles` entries carrying `id`, `keyFile`, `datastore`, storage-location fields, and optional `databaseId`/`defaultVaultId`, up to 256 profiles). Byte compatibility is neither claimed nor fixture-proven; reading or migrating legacy registries is unimplemented.
2. **No `config.toml` write.** Rust onboarding never writes the legacy write-only `config.toml` reference. Not writing it is consistent with the non-compatibility list above; how to treat pre-existing legacy files is unresolved decision register item 5 in `docs/adr/README.md`.
3. **Default artifact locations.** Rust resolves platform data directories (for example `~/Library/Application Support/Kavrix` on macOS) rather than legacy `~/.kavrix` when destinations are not supplied. Legacy artifacts already present under `~/.kavrix` are therefore not detected as an existing installation by default-path inspection; explicit paths still fail closed on occupancy. This interaction is unverified and must not be treated as a migration decision.
4. **Revision-anchor filenames.** Current onboarding writes `<key-file>.database-anchor` and `<recovery-file>.database-anchor` sibling anchors. Legacy compatibility for these names is fixture-covered only for the onboarding artifact family imported under `compat/fixtures/onb001`; behavior against anchors produced outside that fixture family is unverified.
