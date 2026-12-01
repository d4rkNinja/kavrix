# Legacy feature inventory (historical working document)

> **Status: historical working document.** This inventories the features of the
> removed Node.js/TypeScript implementation at legacy commit `b98c9fc`
> (`kavrix@0.3.4`) to drive the native Rust migration. It is migration evidence,
> not a description of the current product. Every feature listed here must be
> either implemented, explicitly dropped, or explicitly deferred with rationale
> in the migration roadmap.

## 1. Vault and database storage model

### 1.1 Two generations coexist
- **Legacy v2 single-vault stores**: one file document or MongoDB document
  per vault, one vault per store, one owner key slot plus recovery slots.
  Created by `init --legacy` or any pre-container install; still fully
  operable (add/get/ls/rm/mv, legacy recovery/key/vault hidden commands).
- **Modern database containers** (`kavrix-database`, canonical JSON schema
  family `database-container`): one container holds many named vaults,
  per-vault wrapped key hierarchies, container-level vault registry, shared
  execution policy state, revision anchor. Created by modern `init`,
  `db init`, and `db migrate --initialize`.
- **Profile registry** bridges them: a protected `datastore-profiles.json`
  (schema version 1 readable, mutations publish version 2) holding up to 64
  named profiles, a selected-profile pointer, and per-profile default vault.
  Registry writes are atomic-rename publications with owner-only ACL/mode
  repair; the profile-config directory itself is ACL-healed.
- **Storage backends**: local file (`<vault>.json`/`kavrix.json` style data
  files with sibling lock files) or MongoDB (database defaulting to `kavrix`,
  collections `kavrix_databases` / `kavrix_vaults` plus collaborative
  collections). MongoDB is zero-knowledge: only ciphertext ever crosses the
  wire. Remote MongoDB requires TLS (`tls=true`/`ssl=true` in the URI);
  plaintext non-local connections are refused unless
  `--allow-insecure-transport`; localhost plaintext is allowed without the
  flag. All multi-document mutations use transactions (a replica set is
  required).

### 1.2 Vault cryptographic model
- Master/root key hierarchy: root key wraps group keys wrap item keys
  (structured model) or item keys directly (legacy flat model). Item payloads
  are AEAD-sealed with per-entity AAD. Attachment contents use chunked
  secretstream-style encryption with per-chunk AAD.
- Passphrase-based unlock: Argon2id (memory 64 MiB–256 MiB, passes 3–10,
  parallelism 4–16, 16-byte salt) derives the key-encryption key that unwraps
  the portable key file's sealed master key. Minimum passphrase 16 bytes for
  **creation**; unlock deliberately accepts any length and fails at
  authentication (uniform failure, no oracle).
- Every vault mutation advances a **revision** counter embedded in
  authenticated data; the **revision anchor** (`kavrix-revision-anchor`
  sidecar/HMAC chain, database variant `kavrix-database-revision-anchor`)
  detects rollback of the vault document to an older state.
- Sealed-state sidecar (`kavrix-authorization-state`, `<key-file>.authorization`):
  encrypted, sequenced authorization snapshots that let execution state survive
  vault-copy attacks.

### 1.3 Data models
- **Legacy flat model**: named credentials (`name` → value) with a monotonic
  revision; snapshots (`item history` does not apply here).
- **Structured model**: database → contexts → services → items → fields and
  notes. Fields carry canonical types (`username`, `password`, `api-key`,
  `url`, `certificate`, `totp-secret`, `recovery-code-list`, `json`,
  `environment-map`, plus accepted spellings like `totp-seed`), sensitivity
  flags, and per-field encryption. Notes are archived (not hard-deleted)
  inside the item aggregate; removed fields are archived likewise. Every item
  carries a shadow `history` chain — bounded retained revisions with metadata
  only, restorable as a fresh revision (`item history restore`).
- Bounded validation everywhere: names, labels, ids, counts, payload sizes
  (local plaintext payload ceiling 4 MiB per record family), structured-tree
  caps (e.g. 20/20/30 contexts/services/items in `context list --tree`),
  registry ≤ 64 profiles / ≤ 128 KiB, backup ceiling 128 MiB plaintext /
  10,000 archive entries / 64 MiB export.

## 2. Session unlock

- Opt-in OS keychain integration (`session enable`): the vault passphrase is
  wrapped and sealed in `<key-file>.session`; the wrapping key lives in the OS
  credential store — macOS Keychain (`security` CLI), Linux Secret Service
  (`secret-tool`, freedesktop Secret Service API), Windows PasswordVault (via a
  PowerShell helper script shipped in the package). Both halves are required;
  either alone is useless; `session revoke` deletes both.
- TTL-bounded (default 12 h, range 1–8760 h); expiry, keychain-loss, and
  key-file changes invalidate fail-closed.
- `--session` flag selects session-based unlock on the legacy flat command
  family and import/export/generate family only; the TUI uses it internally.
- Touch-ID/other biometrics are **not** implemented — keychain is the entire
  trust mechanism, documented as a deliberate limitation.

## 3. Execution firewall (`run`, policies, grants)

### 3.1 `run` execution pipeline
- Shell-free spawn (`spawn` with argument array, `shell: false`); child gets a
  minimal environment plus exactly the injected secret variables named by
  `--secret VAR=NAME` mappings (repeatable).
- Credential values are decrypted in-memory only, injected into exactly one
  child process, redacted from captured output; best-effort zeroization.
- `--json` mode captures child stdout/stderr bounded at 64 KiB per stream;
  output-limit breach kills the child and reports exit 143 with
  `termination: "output-limit"`.
- Windows `.cmd`/`.bat` targets refused (cannot be spawned shell-free).
- Environment validation rejects dangerous keys (`PATH`-family manipulators
  and injection-unsafe names) with exit 14 before spawn; spawn misses exit 18.
- Project file discovery: exactly one of `kavrix.yaml`/`kavrix.yml`/
  `kavrix.json` in the working directory unless `--config` is explicit;
  ambiguity or malformed content fails closed. Environments, variables, and
  secret mappings can be declared there.
- Bare-grant injection name derivation: grant consumed by credential name
  derives the env var by uppercasing, replacing non-alphanumerics with `_`,
  prefixing `_` when leading with a digit.

### 3.2 Stored permission policies
- `permissionEntrySchema` fields: `secret`, `commands` (≤ 64), `operations`
  (exact argv vectors, ≤ 64 ops / ≤ 128 args each), `hashes` (SHA-256 pins of
  executables), `env` allow-list, `reveal` boolean, `ttl` (`^([1-9][0-9]{0,6})([smhd])$`,
  ≤ 30 days), `maxUses` (1–1,000,000), `requireConfirmation` (boolean or ≤ 16
  first-argument tokens), `workingDirectory`, `deny` flag.
- Bounded stores: ≤ 128 policies, ≤ 128 grants, 512-event audit ring per vault.
- `policy check`/`explain` simulate without executing; `lint` statically
  validates; `diff` previews semantic tightening/widening; `suggest` mines
  audit history for candidate policies; `snapshot` is one authenticated read;
  `mode` toggles optional/required enforcement; `import`/`candidates` manage
  inert imported policy candidates (imported firewall payloads never activate
  until explicitly approved).
- Policy evaluation is fail-closed ordered-rule matching: deny overrides, exact
  operation argv match, hash pin verification, working-directory constraint,
  confirmation requirement (exit 17 semantics), TTL/max-uses consumption.

### 3.3 Grants
- Grants are bounded, consumable, revocable delegations: creation requires TTL;
  consumption tracked fail-closed (exhausted/expired/revoked/clock-invalid all
  deny, exit 13).
- Live status rendering distinguishes active/expired/exhausted/revoked and
  `clock-invalid` when wall-clock skew invalidates expiry math.
- Consumption through `run --grant` accepts grant id or credential name.
- Revocation is idempotent-tolerant but strict about id shape (usage error 2
  on malformed ids).

## 4. Agent broker

- `agent run` spawns a long-lived agent process behind a broker: the child
  receives only `KAVRIX_AGENT_BROKER` (socket/pipe path) and
  `KAVRIX_AGENT_TOKEN` (bearer) in its environment; the agent must fetch
  secrets through the broker with `agent exec` or the documented HTTP-ish
  loopback protocol.
- Broker concurrency controls: ≤ 4 concurrent permission evaluations, ≤ 32
  queued requests, 10 s admission timeout; overflow fails closed.
- Every broker-mediated access is a full policy/grant evaluation with audit
  events, never a cached bypass.
- Windows uses named pipes; POSIX uses unix-domain sockets with owner-only
  permissions. Token is random per-broker and never logged.

## 5. Audit

- Per-vault encrypted audit ring (512 events) with bounded sanitized metadata:
  actor (cli/policy/grant/agent), action, target names, outcomes — never
  secret values.
- `audit` renders the most recent events (`--limit`, default 100) newest-first
  in human form or JSON.
- Audit events are themselves encrypted records inside the vault, so the
  datastore cannot read them; tampering with the vault is caught by AAD and
  the revision anchor rather than the audit chain.

## 6. Recovery

- Recovery kits: separate portable-key files (`cvr1_`-prefixed recovery keys)
  sealing vault-unlock capability under an independent passphrase; multiple
  slots per vault; creation writes both the kit file and its revision-anchor
  sidecar.
- `recovery create/verify/status/revoke/use` on both the legacy hidden group
  and the modern `db recovery` group: create (independent passphrase),
  verify (decrypt-check without mutation), status (slot listing), revoke
  (refuses removing the final active slot), use (rotates owner access — the
  previous owner key stops working; writes a fresh owner key file).
- Verification is authentic: wrong kit passphrases and tampered kits are
  indistinguishable failures (uniform authentication failure).

## 7. Backup, export, import, migration

- **Backup** (`backup create/verify/restore`): whole-profile archive format
  `kavrix-database-backup` v1 — canonical-JSON header as AAD, Argon2id
  passphrase KEK, XChaCha20-Poly1305 payload. File-datastore profiles only;
  `--include-firewall` embeds policies+audit; `backup restore-firewall`
  restores policies and bounded audit but discards archived grants.
  Wrong-passphrase vs tamper indistinguishable (exit 10); malformed archive
  exits 16.
- **Vault export/import** (`export`, `import archive`): `kavrix-vault-export`
  format v1 flat / v2 structured; plaintext is canonical JSON of entries plus
  optional structured payload/policies; AEAD-sealed under a passphrase-derived
  key. Prefix selection and overwrite semantics; empty prefix selection exits
  11; archive parsed before unlock is requested (fail fast).
- **`import env`**: strict `.env` parsing with line-numbered errors,
  all-or-nothing atomic vault update, `--delete-source` securely-ish removes
  the source after success.
- **`db migrate`**: copies a vault between profiles/stores with optional
  destination initialization; file-destination initialization only; 7-frame
  stdin contract.
- **Self-update** (`update`): npm-global installs only; registry/tags
  validated; unsupported layouts refuse fail-closed.

## 8. Key files and platform protections

- Portable key file format `-----BEGIN CREDVAULT PORTABLE KEY-----` with strict
  ASCII armor: unprotected 7-line and protected 17-line variants (see
  compatibility doc for byte-level format).
- Owner-only permissions enforcement: POSIX mode repair to `0600`/`0700`,
  Windows ACL verification/repair via PowerShell helpers
  (`icacls`-equivalents), fail-closed `KEY_FILE_UNSAFE` when a foreign ACL or
  permissive mode is detected. Doctor-heal can repair modes/ACLs on key files,
  data-file parents, the profile registry, and the artifact home.
- Sibling lock files (`<data-file>.lock`) with owner-PID deadlock reclaim,
  atomic publication via temp+rename for every mutation.
- Path safety: destinations validated against symlink races, parent creation,
  and overwrite rules; revision anchors at deterministic sibling paths
  (`<file>.anchor` style).

## 9. Interactive TUI

- Ink-based full-screen app, 13 screens (per `packages/tui` showcase/state
  modules): unlock/vault selection, credential dashboard, detail views,
  structured browsing (contexts/services/items/fields/notes), policy/grant
  views, audit view, settings.
- Command palette on `:`/`Ctrl+K`; `/` opens credential filtering; vim-ish and
  arrow navigation; mouse support (SGR + X10 protocols) with
  `--no-mouse`/`KAVRIX_TUI_MOUSE=0` opt-outs.
- Themes: `gold` (default), `ocean`, `magma`, `forest`, `violet`; selection
  precedence `--theme` flag > `KAVRIX_TUI_THEME` > `~/.kavrix/tui-theme.json`
  > default; unknown ids fail closed. ASCII fallback mode (`--ascii`,
  auto-detected for limited terminals). `NO_COLOR` honored.
- Splash screen (skippable with `--no-splash`/`KAVRIX_TUI_NO_SPLASH=1`);
  reduced-motion honored (`KAVRIX_TUI_REDUCED_MOTION`,
  `PREFERS_REDUCED_MOTION`); screen-reader mode via `INK_SCREEN_READER`.
- Idle auto-lock: 2 minutes of inactivity or 15 minutes since unlock,
  whichever first; locking wipes decrypted state and returns to unlock.
- All rendered untrusted content control-sanitized; values masked by default;
  reveal is explicit and time-bounded.
- TUI operations go through the same use-case ports as the CLI — no separate
  crypto or storage path.

## 10. Onboarding

- `init` interactive onboarding: welcome screen, storage choice, destinations,
  protected creation, post-creation verification of the recovery kit before
  selecting the profile.
- Writes `config.toml` under `~/.kavrix` as a non-secret onboarding reference —
  **the file is generated but never read back by any code path** (documented
  quirk; a migration decision, not a behavior to replicate blindly).
- First-run hint on bare `kavrix` when no profile registry exists.

## 11. Output, terminal, and UX guarantees

- Stable exit codes (0/1/2/10/11/12/13/14/15/16/17/18, plus child propagation).
- Non-interactive output ANSI-free; JSON compact single-line with control
  escaping; errors single-line sanitized `error:` on stderr (or JSON envelope).
- Masked prompts for all interactive secret input; paste-safe; echo disabled;
  wiping of input buffers best-effort.
- Spinner/progress rendering disabled when non-TTY; reduced-motion honored in
  TUI animations.
- Confirmation flows: `db vault remove` needs exact `REMOVE <vaultId>`;
  `destroy` needs two typed confirmations with a per-run 12-hex challenge;
  interactive confirmations reprompt on mismatch rather than accepting.

## 12. Test and verification infrastructure (legacy)

- 82 CLI test files; crypto 19; key-files 25; schemas 21; storage 13; TUI 13;
  core 2; runner 1 — vitest with isolated fake `$HOME` per worker
  (`scripts/test-isolated-home.mjs`), real child-process spawning, real
  filesystem ACL checks, real (non-mocked) keychain probes where available.
- Coverage gates: branches 80 / functions 85 / lines 85 / statements 85, v8
  provider, deliberate exclusions documented in `vitest.config.ts`.
- Windows: serialized file parallelism (concurrent process-spawning suites
  starve on hosted runners); test timeouts 360 s Windows / 120 s elsewhere.
- Acceptance harnesses outside vitest: `acceptance/pre-ci/all-commands` —
  real packed-CLI end-to-end runs including a pinned `expectedHelpPaths`
  list (init, db ping, add, get, ls, view, stats, rm, has, mv, doctor,
  doctor health, recovery ×5, vault ×2, key ×4…) exercised against the
  packed tarball; plus pre-CI packaging/dry-run gates.
- MongoDB integration suites skip cleanly without a live replica set
  (credential-gated).
- Plaintext-canary tests: ciphertexts, files on disk, and MongoDB documents
  are scanned for plaintext secret material.

## 13. Packaging and distribution

- npm package `kavrix` with a `files` allowlist, `prepack` verification,
  compiled ESM output + type declarations only; engines
  `node >=24.12.0 <25 || >=25.1.0`; single dependency-of-note surface
  (commander 15, ink, zod, argon2/bcrypt-ish native deps via
  `@node-rs/argon2`-family, mongodb driver — see legacy lockfile for exact set).
- Trusted-publishing CI: provenance attestations, registry-integrity
  reconciliation, GitHub release mirroring.
- `bin` entry bootstraps `runLocalCli` with lazy dynamic imports per command
  family (fast `--help`, fast `--version`).

## 14. Documented limitations carried into migration decisions

- No protection against a compromised unlocked host, same-user malware,
  keyloggers, screen/clipboard capture, or administrators — the threat model
  states this explicitly; docs never claim otherwise.
- JavaScript string immutability means best-effort (not guaranteed) memory
  zeroization — the Rust implementation can and should do materially better,
  and the migration roadmap calls this out as an improvement area rather than
  a compatibility constraint.
- MongoDB server can always delete/withhold data — availability is not part of
  the zero-knowledge guarantee; only confidentiality/integrity of content.
- The `config.toml` written at onboarding is write-only legacy residue.
- `recovery verify` and `key verify` share one handler implementation; some
  help text diverges from behavior nuances (see command inventory §9).
