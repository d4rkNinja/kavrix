# Legacy compatibility requirements (historical working document)

> **Status: historical working document.** This page pins the byte-level and
> behavioral contracts of the removed Node.js/TypeScript implementation at
> legacy commit `b98c9fc` (`kavrix@0.3.4`) that the native Rust implementation
> must satisfy to interoperate with existing user data. It is migration
> evidence. Compatibility here means: *a vault/key-file/archive written by the
> legacy CLI must be readable (and where stated, writable) by the native CLI,
> and vice versa where the roadmap requires write-compatibility.* Any contract
> the native implementation deliberately breaks must be recorded in the roadmap
> with a migration path — never silently.

## 1. Cryptographic primitives (non-negotiable)

- **AEAD**: XChaCha20-Poly1305-IETF, detached tags. Nonce 24 bytes (base64url =
  exactly 32 characters), tag 16 bytes (base64url = exactly 22 characters).
  Every ciphertext carries a versioned envelope with exact authenticated
  context.
- **KDF**: Argon2id for passphrase-derived keys. Parameter bounds enforced at
  parse/creation: memory 65,536–262,144 KiB, passes 3–10, parallelism 4–16,
  salt 16 bytes. `MIN_PASSPHRASE_BYTES = 16` enforced for **new** passphrases
  only; unlock accepts any input and fails at authentication.
- **Key encoding**: portable keys `cvk1_`, recovery keys `cvr1_`, followed by
  base64url of `key (32 bytes) ‖ checksum (5 bytes)`. Checksum = first 5 bytes
  of SHA-256 over `domain-string ‖ key`, where the domain strings are
  NUL-suffixed: `credvault/portable-key-checksum/v1\0` and
  `credvault/recovery-key-checksum/v1\0` respectively.
- **HKDF** (SHA-256) info strings for key wrapping:
  `credvault/v1/portable-key-wrap`, `credvault/v1/recovery-key-wrap`,
  `credvault/v1/device-key-wrap`.
- **HMAC**: SHA-256 for revision anchors; anchor HKDF key derived with a zero
  salt and info `kavrix/revision-anchor/hmac-key/v1`.
- Implementations must use reviewed libraries; the Rust port must reproduce
  these exact parameter sets — they are part of the ciphertext, not tunables.

## 2. Domain-separation strings (byte-exact)

The legacy tree mixes `credvault/…` (original branding, still load-bearing in
formats) and `kavrix/…` (later domains). **Both spellings are permanent
parts of the wire format.** Changing either breaks decryption of existing
data. Complete inventory:

| Domain string | Used for |
| --- | --- |
| `credvault/aad/v1` | canonical AAD serialization prefix |
| `credvault/portable-key-file/v1` | portable key file AEAD AAD |
| `credvault/portable-key-checksum/v1\0` | portable key checksum domain |
| `credvault/recovery-key-checksum/v1\0` | recovery key checksum domain |
| `credvault/v1/portable-key-wrap` | HKDF info |
| `credvault/v1/recovery-key-wrap` | HKDF info |
| `credvault/v1/device-key-wrap` | HKDF info |
| `credvault/attachment-secretstream/v1` | attachment chunk AAD domain |
| `kavrix/database-aad/…` family | database container record AAD |
| `kavrix/database-root-wrap` | root key wrap |
| `kavrix/database-recovery-wrap` | recovery wrap inside containers |
| `kavrix/database-vault-payload-digest` | vault payload digest |
| `kavrix/database-backup-aad` | backup archive AAD |
| `kavrix/vault-export-aad` | vault export archive AAD |
| `kavrix/session-unlock-aad` | session unlock sealed blob AAD |
| `kavrix/authorization-state-aad` | authorization-state sidecar AAD |
| `kavrix/rotation-checkpoint/v1\0` | rotation checkpoint (NUL-suffixed) |
| `kavrix/rotation-record-set/v2\0` | rotation record set (NUL-suffixed) |
| `kavrix/revision-anchor/hmac-key/v1` | revision anchor HKDF info |

Before freezing the Rust implementation, re-extract this table mechanically
from the legacy tree (`grep -R` over `packages/crypto/src` and
`packages/schemas/src` for string literals containing `/v1`/`/v2`); the table
above is a hand transcription and the NUL-suffixed entries in particular must
be verified character-for-character.

## 3. Canonical AAD binary serialization

`packages/crypto/src/aead.ts` defines the authenticated-data layout. Byte
order is fixed and big-endian:

1. Length-prefixed domain string `credvault/aad/v1`.
2. `u32BE` version.
3. Length-prefixed ASCII `vaultId`, `entityType`, `entityId` (each length-
   prefixed in order).
4. Presence bytes + optional `groupId`/`parentId` fields.
5. Purpose string.
6. `u32BE` schemaVersion.
7. `u32BE` keyVersion.

Attachment chunks use domain `credvault/attachment-secretstream/v1` followed
by the base context, then `u32BE` version `1`, then `u32BE` chunkIndex.
Length-prefix width must be re-read from the implementation during the port
(u32BE vs u16BE per field — do not assume uniformity).

Encrypted record entity types (12, fixed set): `vault-preferences`, `group`,
`item`, `attachment`, `attachment-chunk`, `audit-event`, `history`,
`device-label`, `wrapped-root-key`, `wrapped-group-key`, `wrapped-item-key`,
`wrapped-attachment-key` — each with its matching purpose string. Unknown
entity types/purposes fail closed.

## 4. Portable key file format (byte-exact)

ASCII-armored block, strict ASCII, maximum total size 16,384 bytes:

```
-----BEGIN CREDVAULT PORTABLE KEY-----
Version: 1
Binding: <binding>
Vault-ID: <vault-id>
Key-ID: <key-id>
…headers…
<base64url body lines>
-----END CREDVAULT PORTABLE KEY-----
```

- **Unprotected** form: 7 lines total. **Protected** form: 17 lines total,
  carrying the Argon2id parameter block and the
  `argon2id+xchacha20-poly1305-ietf` KDF identifier. Line endings, exact
  header names/casing, ordering, and armor dash counts are part of the
  format; parsers are strict (no tolerance for extra whitespace or reordered
  headers).
- AEAD AAD for the sealed payload: `credvault/portable-key-file/v1`.
- The armor label is the historical string `CREDVAULT PORTABLE KEY` — it is
  not rebranded and must not be changed in files the native CLI reads or
  writes for compatibility.

**Action item:** before implementing, transcribe the exact header grammar
(header names, order, which headers appear in protected vs unprotected forms,
line-length wrapping rules for base64 body lines) directly from
`packages/key-files/src/key-file.ts` and its tests — the summary above is
structural, not yet a grammar.

## 5. On-disk record formats

- **Revision anchors**: JSON document `format: "kavrix-revision-anchor"`,
  `version: 1`, HMAC-SHA256 tag chain; database variant
  `kavrix-database-revision-anchor` carries canonically-ordered `vaultHeads`
  (≤ 1000 entries) and is capped at 128 KiB. Canonical ordering means the
  comparison is byte-stable across implementations — the native port must
  reproduce the same canonical JSON serialization (key ordering rules,
  no whitespace) used by the legacy `canonicalJson` helper.
- **Authorization state sidecar** (`<key-file>.authorization`): format id
  `kavrix-authorization-state`, monotonically sequenced, sealed-state envelope
  (AEAD, domain `kavrix/authorization-state-aad`).
- **Database backup**: JSON document `format: "kavrix-database-backup"`,
  `version: 1`; the canonical-JSON header bytes themselves are the AAD,
  length-prefixed with a u32BE behind the backup domain; payload encrypted
  under an Argon2id-derived passphrase KEK.
- **Vault export**: `format: "kavrix-vault-export"`; v1 = flat entries, v2 =
  structured payload; plaintext = canonical JSON of entries plus optional
  `structured`/`policies` members.
- **Datastore profile registry** (`datastore-profiles.json`): version 1 files
  must be readable; all mutations publish version 2 (which adds
  `defaultVaultId`); v1 readers cannot read v2 — downgrade is explicitly
  unsupported and the native CLI must replicate that one-way ratchet.
  ≤ 64 profiles, ≤ 128 KiB total, strict filename/database/collection
  validation regexes (transcribe from `packages/storage`/`schemas` before
  freezing).
- **Session unlock blob** (`<key-file>.session`): sealed under
  `kavrix/session-unlock-aad`, TTL-bearing, bound to both the key file
  content and the keychain-held wrapping key.
- **MongoDB document shapes**: canonical schemas in
  `packages/schemas/src/database-container` and vault-record modules; default
  collections `kavrix_databases`/`kavrix_vaults` plus collaborative families
  (`kavrix_collaborative_vaults`, device registries, operation
  outcomes/tombstones, destruction tombstones, finalized mutation links,
  authorization checkpoints). Document `_id` schemes, field names, and index
  expectations are wire format — re-derive from schema sources.

## 6. Canonical JSON rules

Multiple formats depend on byte-stable canonical JSON. The legacy
implementation's rules (verify against `canonicalJson` in the schemas/crypto
packages before freezing):

- Object keys sorted (confirm exact collation — code-unit order vs locale);
- no insignificant whitespace;
- numbers serialized without exponent forms for the integer ranges in use;
- unicode passed through unescaped beyond JSON requirements;
- undefined members omitted.

Any deviation breaks backup/export/anchor interoperability. **Action item:**
pin the exact rules with test vectors generated from the legacy
implementation and store those vectors under `compat/fixtures`.

## 7. Behavioral compatibility contracts

These are observable behaviors the native CLI must reproduce for automation
compatibility:

1. **Exit codes** (all of them): `0` ok, `1` unclassified, `2` usage, `10`
   auth, `11` credential-missing, `12` authorization-denied, `13`
   grant-invalid, `14` invalid-configuration, `15` datastore-failure, `16`
   security-integrity, `17` confirmation-required, `18` execution-failed;
   child exit propagation and `128+n` signal mapping; output-limit kill →
   `143` with `termination: "output-limit"`.
2. **Error envelope** `{"error":{"code","exitCode","message"}}` with exact
   `CLI_ERROR_CODE` spellings; emitted once; human error line suppressed when
   JSON mode is active.
3. **Unknown command**: exit 2, `error: unknown command '<name>'` exactly
   once on stderr plus usage, stdout empty, ANSI-free.
4. **JSON output**: compact `JSON.stringify` semantics — most importantly the
   same escaping of control characters (`\u0000`–`\u001f`, `\u007f`–`\u009f`
   backslash-escaped), one document per line, LF line endings.
5. **Stdin frame protocol**: LF-separated, `\r\n` normalized, strict UTF-8,
   ≤ 7 frames, ≤ 1 MiB per frame, exact per-command frame orders (see command
   inventory §7, including the documented destroy-order caveat).
6. **Confirmation strings**: `DESTROY <vaultId>` / `DELETE REVISION <rev>
   <challenge>` / `REMOVE <vaultId>` byte-exact; challenge is 12 uppercase
   hex chars printed to stderr before reading input.
7. **Masking/redaction**: `[REDACTED]` literal in masked output; injected
   values redacted from captured child output.
8. **Uniform authentication failure**: wrong passphrase and tampered
   ciphertext indistinguishable; no length pre-validation on unlock
   passphrases.
9. **TLS policy**: remote non-TLS MongoDB URIs rejected;
   `tls=false`/`sslValidate=false` always rejected even on localhost;
   `--allow-insecure-transport` relaxes only plaintext-non-local.
10. **Argon2id parameter envelopes**: reading files with parameters anywhere
    inside the bounded ranges must work (they were legal when written).
11. **Non-TTY JSON implications**: commands documented as flipping to JSON on
    piped stdout must flip identically (or the migration must consciously
    drop the implication and document it).

## 8. What is deliberately NOT a compatibility constraint

- Memory-zeroization quality (Rust can do strictly better; improvement, not
  divergence).
- The write-only `config.toml` onboarding artifact (drop or repurpose
  deliberately).
- Ink/TUI internal implementation details (screen layout is UX, not wire
  format) — but keybindings, theme ids, env vars, and idle-lock timings are
  user-visible behavior worth preserving unless deliberately changed.
- Node-specific failure modes (npm install detection in `update`, etc.) —
  the native update story is a fresh design; no byte contracts apply.
- Legacy directory names inside the old repo layout (they never shipped in
  artifacts).
- The stale alias comments / nonexistent bare-grant creation form (see
  command inventory §9) — replicate the *behavior* of the binary, not the
  comments.

## 9. Fixture strategy

`compat/fixtures` in the native repo holds pinned fixtures generated by the
legacy implementation. Minimum fixture set to generate before deleting the
legacy checkout:

1. Portable key files: unprotected + protected at min/max Argon2id bounds.
2. Legacy v2 flat vault file with ≥ 3 credentials, one empty value, one
   unicode/binary-ish (base64-framed) value, plus its anchor sidecar.
3. Database container (file store) with ≥ 2 vaults, structured items covering
   every canonical field type, notes, archived items, history chains,
   attachments, plus anchors.
4. Backup archives with and without `--include-firewall`.
5. Vault export archives v1 and v2, with and without policies.
6. Recovery kits (multiple slots) + authorization-state sidecars + session
   blobs (session blob tested for parse only — keychain half is
   machine-bound).
7. Profile registries at schema v1 and v2.
8. Canonical-JSON vectors: object key ordering, unicode, nested empty
   containers, integer edge values.
9. A MongoDB dump (documents only) of both v2-vault and database-container
   records.

Each fixture must ship with a plaintext manifest describing expected
decryption outcomes, so native tests prove real interop rather than
self-consistency.
