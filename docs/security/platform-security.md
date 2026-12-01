# Platform security

## Filesystem

Protected files require owner-only creation and permissions, strict path validation, symlink/hardlink resistance appropriate to platform, bounded reads, conflict handling, atomic publication, and ACL repair evidence. Native Windows behavior cannot be inferred from POSIX tests.

## Keychains

Windows Credential Manager, macOS Keychain, and Linux Secret Service are convenience boundaries with different prompting/persistence/locking behavior. Sealed material and wrapping keys remain separate. Keychain absence or denial fails closed or omits the feature explicitly.

## Processes

Use argv arrays, never shells for untrusted/secret-bearing execution. Validate executable identity/hash and platform script restrictions. Signal/exit behavior differs by platform and requires native evidence. Process injection is not sandboxing.

## Terminal/desktop

Terminals and webviews are hostile output/input boundaries. Sanitize controls, mask secrets, honor non-interactive mode, restore terminal state, isolate Tauri capabilities, and never equate window close with cryptographic lock.
