# Secret reveal and copy contract

## Decision order

1. Invocation-scoped unlock must be active (`Locked` otherwise).
2. The credential reference resolves against freshly re-authenticated storage; missing/ambiguous/foreign-vault references fail closed.
3. Field policy is evaluated before decryption:
   - `copyable: false` → `AuthorizationDenied` for copy.
   - `copyPolicy`: `never` → `AuthorizationDenied`; `confirm` → `ConfirmationRequired` until the caller passes `confirmed: true`.
   - Sensitive fields additionally enforce `revealPolicy`: `never` → `AuthorizationDenied`; `confirm` → `ConfirmationRequired`; `timed` may govern interface re-masking.
4. Only then is the stored value projected to `RevealedFieldValue`/`RevealedFieldValue`-derived clipboard text.

## `credential_reveal_field` (`OP-CRED-005`)

Returns the typed plaintext (`text`, `secret`, `number`, `boolean`, `texts`, `secrets`, `recovery-codes`, `environment-map`) — the only response allowed to carry sensitive material. Missing/inapplicable/unreadable values produce `NotFound`-class failures, not partial plaintext. The explicit legacy `empty` state is revealable as a typed `RevealedFieldValue::Empty` zero-length value; it is still not a present secret scalar and remains non-injectable.

**Implementation limitation:** `reauthenticationPolicy` (`always`/`after-lock`) is stored and projected on fields but is not yet evaluated — no session-reauthentication or policy/grant evaluator is wired, so those policies are currently metadata, not enforced gates. `revealPolicy`/`copyPolicy` on sensitive fields are enforced on every call.

## `credential_copy_field` (`OP-CRED-006`)

Same authority model as reveal, but the plaintext is written to the OS clipboard inside Rust through the `ClipboardPort` (`LocalClipboard`, `arboard`-backed) and is never returned to the caller or the JavaScript/webview boundary.

- `auto_clear_seconds` (bounded 1–600) schedules a best-effort clear that only erases the clipboard when it still holds the copied value — unrelated clipboard content is never overwritten. Copying the explicit `empty` state returns the typed unsupported outcome (an empty clipboard write is indistinguishable from clearing).
- Clipboard managers, synchronous owners, screenshots, OS history, and user pastes can retain copies; no guaranteed erasure is claimed.
- Headless/unsupported platforms — including any invocation without a composed `ClipboardPort` — return the typed unsupported outcome; there is no fallback to printing or revealing the secret.

## Secure notes (`OP-NOTE-004`/`OP-NOTE-005`)

The same decision order applies to secure-note content: sensitive notes (the default) require explicit confirmation on every `note_reveal_content`/`note_copy_content` call; standard notes do not. Note copy routes through `CredentialService::copy_secret_text_best_effort` exactly like field copy — plaintext never returns to the caller and never crosses the JavaScript boundary. Sensitivity downgrade is itself a gated operation (`confirm_sensitivity_downgrade`). Note titles, formats, sensitivity labels, and counts are metadata, not secrets. CLI `note show --reveal` emits plaintext to stdout/JSON only after the gate, with the same terminal-exposure residuals as field reveal. There is no bulk note export surface.

## Interface duties

- **CLI**: reveal requires the explicit `--reveal` flag (`credential show --reveal`, `credential field get --reveal`); copy uses `credential field get --copy` through the platform adapter and prints nothing secret.
- **TUI**: revealed values render only inside a RevealView overlay cleared on exit; copy uses the shared adapter.
- **Desktop**: reveal is an explicit `credential_reveal_field` IPC call feeding ephemeral component state; copy prefers `credential_copy_field` so plaintext never enters JavaScript.

## Residuals

Reveal/copy cannot be revoked after exposure: terminal scrollback, screenshots, clipboard history, allocator remnants, and downstream consumers may retain plaintext. Interfaces may re-mask or schedule clearing but must not claim erasure.
