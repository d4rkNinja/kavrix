# Secret-memory management

**Status:** implemented baseline using centralized zeroizing/redacted types.

Sensitive application values use private secret wrappers and explicit exposure methods. Ordinary debug, display, response DTOs, logs, tracing metadata, CLI output, support text, and desktop events must not contain portable keys, passphrases, root keys, decrypted credentials, secure notes, or MongoDB URIs.

Redaction is source-prevention first: secrets are never placed into ordinary structured fields, and redaction is an additional layer rather than retroactive cleanup of already unsafe strings.

Residual copies are documented in `docs/architecture/secret-memory-model.md`. No claim is made that process exit, locking memory, or zeroizing one Rust allocation erases every copy held by allocators, the OS, terminals, webviews, swap, or crash artifacts.
