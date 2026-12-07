# Feature 04/05 raw IPC security probes and executable organization evidence

Date: 2026-07-03
Agent role: `.factory/droids/security-qa-agent.md`
Scope owner: Security & QA delegated task for Feature 04/05 completion evidence

## Files changed in this scope

- `src/infrastructure/ipc/tauri.rs`
  - Extracted the credential/organization command routing table into
    `credential_organization_invoke_handler<R>()`, reused by both production
    desktop composition and mock-runtime probes.
  - Production desktop composition now delegates first to that shared table and
    then to the onboarding-only table. The split is necessary because
    `onboarding_initialize` accepts the concrete Wry `AppHandle`, so the full
    production table cannot instantiate under Tauri's `MockRuntime`. Feature
    04/05 command registration itself is not duplicated.
- `src/infrastructure/ipc/mod.rs`
  - Registered the new test-only probe module.
- `src/infrastructure/ipc/probe_tests.rs`
  - New raw invoke-handler probes using disposable encrypted file vaults.
- `tests/org_parity.rs`
  - New black-box executable organization round-trip and multi-process
    concurrency evidence.
- `Cargo.toml`
  - Added `tauri = { version = "=2.13.0", features = ["test"] }` under
    `[dev-dependencies]`. This is strictly required because Tauri's
    `tauri::test` module is feature-gated in downstream crates. The feature is
    dev-only; `cargo check --locked --lib` still passes for production code.
    `Cargo.lock` did not require a dependency addition for this feature; the
    visible lockfile delta in the worktree belongs to the parallel
    `unicode-segmentation` work.

No TUI, migration, desktop-frontend, documentation, or `tests/cli_blackbox.rs`
files were edited. No commit was created.

## Harness construction and evidence boundary

The probes use:

- Tauri 2.13.0 `tauri::test::mock_builder()`;
- `generate_context!("desktop/tauri.conf.json", assets = noop_assets(), test = true)`;
- the generated production configuration/capability ACL context;
- `WebviewWindow::on_message` through `tauri::test::get_ipc_response`;
- the same `tauri::generate_handler!` credential/organization table used by
  production composition;
- real `CredentialService`, `FolderService`, `TagService`, and `NoteService`
  behavior backed by encrypted disposable file vaults under
  `target/kavrix-test-tmp/`.

This is stronger than direct function-call tests: it exercises real command
routing, Tauri command argument extraction, serde deserialization, typed error
serialization, async command completion, invoke-key checking, local/remote
origin ACL resolution, and production service behavior.

It is **not** live browser evidence. It does not execute WebKit/WKWebView,
JavaScript, CSP, the React frontend, desktop event rendering, OS clipboard
integration, packaging, or the production Wry event loop. ACL evidence is the
real Tauri webview message/ACL resolution path in the mock runtime using the
production generated context, not a browser exploit test.

## Raw IPC probe matrix

All rows below passed in:

```text
cargo test --locked --lib ipc::probe_tests --no-fail-fast
running 2 tests
2 passed; 0 failed
```

| Probe | Input class | Expected security outcome | Actual outcome |
|---|---|---|---|
| Empty folder reference | `folder_get` with `reference: ""` | typed validation rejection, no service confusion | `category: "validation"` |
| Oversized folder reference | 513-byte reference | transport validation bound | `category: "validation"` |
| Invalid folder name | surrounding whitespace | domain validation rejection | `category: "validation"` |
| Circular folder move | parent moved beneath its descendant | fail-closed cycle rejection | `category: "validation"`, message identifies descendant rejection |
| Self-parent folder move | parent equal to moved folder | fail-closed validation rejection | `category: "validation"` |
| Cross-vault folder operation | well-formed but wrong `vaultId` | fail before object resolution | `category: "authorization-denied"` |
| Cross-vault tag assignment | well-formed but wrong `vaultId` | fail before object resolution | `category: "authorization-denied"` |
| Cross-vault note metadata access | well-formed but wrong `vaultId` | fail before object resolution | `category: "authorization-denied"` |
| Locked vault organization access | `credential_lock` then `folder_list` | reauthentication required | `category: "authentication"` |
| Unconfirmed sensitive note reveal | `confirmed: false` | no content disclosure | `category: "confirmation-required"`; no canary content |
| Unconfirmed sensitive note clipboard copy | `confirmed: false` | confirmation gate before clipboard/platform behavior | `category: "confirmation-required"`; no canary content |
| Stale note revision | `expectedRevision: 99` | revision conflict | `category: "conflict"` |
| Oversized note content | 1,048,577 bytes (one over 1 MiB) | resource-bound validation rejection | `category: "validation"`; no content echo |
| Note create receipt | sensitive Markdown note | secret-free mutation receipt | receipt has ids/revisions only; recursive scan finds no `content` key |
| `note_get_metadata` | existing sensitive note | metadata-only response | recursive scan finds no `content` key and no canaries |
| `note_list` | existing sensitive note | metadata-only list response | recursive scan finds no `content` key and no canaries |
| Recursive folder removal without confirmation | `strategy: "recursive", confirmed: false` | destructive operation blocked | `category: "confirmation-required"` |
| Missing required transport property | `folder_create` without `name` | Tauri/serde rejection before service | invoke error string is an `invalid args` serde error |
| Wrong transport property type | `name: 42` | Tauri/serde rejection before service | invoke error string is an `invalid args` serde error |
| Unknown transport property | `unexpected: true` | `deny_unknown_fields` rejection | invoke error string is an `invalid args`/unknown-field serde error |
| Raw bytes body | bytes instead of JSON for typed command | typed payload-shape rejection | error states the command expected a JSON key but received a bytes payload |
| Remote-origin invoke | `https://remote-attacker.example/` invoking `folder_list` | ACL denial before command execution | `Command folder_list not allowed by ACL` |
| Canary scan | every success/error response asserted in the probes | no master/recovery/credential/note canary leakage | passed; intentional confirmed reveal was not part of the no-leak scan rows |

### Transport-shape limitation: duplicate keys

`tauri::test::get_ipc_response` accepts `InvokeBody::Json(serde_json::Value)`.
A duplicate JSON object key cannot survive into that `Value`; it has already
been collapsed by the caller-side JSON parser. `InvokeBody::Raw` is not parsed
as JSON by typed commands at all and is rejected as a bytes payload. Therefore
duplicate-key deserialization cannot be probed through this supported mock IPC
surface without adding a new pre-parser injection hook. This is a harness-layer
coverage limitation, not evidence that duplicate keys are accepted or rejected
by a browser JSON parser.

### Cross-vault limitation

The service unlock model is invocation-scoped to one authoritative vault. The
probes prove that a syntactically valid wrong vault id fails closed before
folder/tag/note object resolution. They do not create a second simultaneously
unlocked valid vault in one service instance, because that state cannot exist
in the current service contract.

## Executable CLI evidence

Command:

```text
cargo test --locked --test org_parity cli_organization_round_trips_keep_revisioned_engine_state_coherent -- --nocapture
1 passed; 0 failed
```

Observed black-box executable consistency evidence:

- `folder create Operations` returned `folderRevision: 0`, `vaultRevision: 1`.
- Nested folder creation returned `vaultRevision: 2`.
- `folder show` agreed with the creation receipt for id/path and reported the
  child relationship.
- `folder tree` contained the same root/child ids.
- Tag creation returned `tagRevision: 0`.
- Secure-note creation returned `noteRevision: 0` and no content field.
- Metadata readback agreed for id, title, format, sensitivity, folder, tags,
  pin state, and revision, with no content key.
- Unconfirmed reveal failed nonzero and did not echo the note canary.
- Confirmed reveal returned exactly the intended secret through the deliberate
  reveal boundary.
- `note unpin` advanced the note revision to 1.
- `note edit --new-title` advanced it to 2, and subsequent lookup by the new
  title reported revision 2 and unpinned state.
- Passphrase, recovery passphrase, and note-content canaries did not appear in
  create/metadata/error output where disclosure was not intentional.

## Multi-process mutation/concurrency evidence

Commands:

```text
cargo test --locked --test org_parity concurrent_cli_note_mutations_are_exactly_once_and_fail_closed -- --nocapture
1 passed; 0 failed
```

Six independent `kavrix` processes concurrently created six unique secure
notes against the same encrypted file vault. The scheduler-dependent outcome
varied across repeated runs: observed distributions included four successful
writes with two typed nonzero failures, and five successful writes with one
typed nonzero failure. One four/two example was:

```text
race-note-0: 1, race-note-1: 0, race-note-2: 0,
race-note-3: 0, race-note-4: 0, race-note-5: 1
```

The final full-suite run produced five successes and one failure. Every
observed failure used this typed machine envelope:

```json
{
  "error": {
    "code": "UNCLASSIFIED_FAILURE",
    "exitCode": 1,
    "message": "The credential changed concurrently; retry the operation."
  }
}
```

The final `note list --limit 100` contained exactly the titles whose writers
returned success: no duplicate effects, no partial mutation from failed
writers, no lost successful mutation, readable final vault, no panic text, and
no plaintext canary output. This matches the file-store design in which lock
contention is nonblocking and may produce a retryable conflict rather than
queueing writers.

Platform scope: this evidence is from macOS/Unix-like `flock` behavior in the
current development environment. It must not be generalized to Windows.

## Defects and gaps found

1. **CLI concurrency conflicts are typed but misclassified as unclassified.**
   Domain `CredentialError::Conflict` currently maps to CLI
   `UNCLASSIFIED_FAILURE`/exit 1 rather than a stable conflict-specific class.
   The envelope is machine-typed and safe, but automation cannot distinguish
   retryable write conflicts from miscellaneous internal failures. This was
   not fixed because `src/commands/support/credential.rs` and
   `src/core/errors.rs` are outside this delegation's ownership.

2. **True direct-engine calls are impossible from `tests/org_parity.rs` under
   current production visibility.** `CredentialService`, `FolderService`,
   `TagService`, `NoteService`, their request types, and their methods are
   `pub(crate)`. External integration tests cannot name or invoke them.
   `tests/org_parity.rs` therefore honestly provides black-box executable
   consistency and concurrency evidence, not CLI-vs-direct-engine parity. I
   did not widen production visibility or duplicate engine logic to fake that
   evidence. Closing this gap requires an orchestrator-approved architectural
   decision: either expose a narrow test-support/engine facade, intentionally
   make the service API public, or move the parity test into crate-internal
   test scope.

3. **Tauri/Wry runtime split.** The Feature 04/05 command table is shared
   exactly, but onboarding commands cannot instantiate in `MockRuntime`
   because `onboarding_initialize` uses concrete Wry `AppHandle`. Production
   composes the shared Feature 04/05 router plus an onboarding router. Thus
   these probes prove Feature 04/05 registration and routing exactly, not the
   onboarding command list.

4. **No live desktop/webview automation.** ACL evidence uses Tauri's real
   webview-message ACL resolution path and generated production ACL context,
   but there is no browser/CSP/React/OS clipboard evidence.

5. **Clipboard success path is environment-bound.** The probes establish that
   confirmation policy is evaluated before clipboard access for unconfirmed
   sensitive copy. They do not claim successful OS clipboard behavior in a
   headless test environment.

## Commands run and results

```text
cargo check --locked --lib
# passed

cargo test --locked --lib ipc::probe_tests --no-fail-fast
# 2 passed; 0 failed

cargo test --locked --test org_parity -- --nocapture
# 2 passed; 0 failed

cargo test --locked --test org_parity concurrent_cli_note_mutations_are_exactly_once_and_fail_closed -- --nocapture
# passed; concurrency distribution/envelopes recorded above

cargo clippy --locked --test org_parity --lib -- -D warnings
# passed
```

`rustfmt --edition 2024` was run only on the owned Rust files.

Test artifacts were confined to `target/kavrix-test-tmp/`; fixture `Drop`
implementations remove their directories. A post-test check found no leftover
`ipc-probe-*` or `org-parity-*` directories.

## Residual decision required

The orchestrator must decide whether the engine API should gain an intentional
narrow integration-test facade. Until then, the requested CLI-vs-direct-engine
parity matrix remains partially blocked by architecture and must not be marked
fully verified. The evidence above should be treated as raw IPC/security
verification plus executable consistency/concurrency verification, not as a
complete cross-interface parity proof for TUI/desktop keyboard or webview
behavior.
