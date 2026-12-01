# Secret lifecycle

Secrets move through input, memory, cryptographic wrapping, storage, authorization, release, injection/display/copy, and destruction. Every stage must be explicit.

## Lifecycle rules

- Input only through masked prompts, protected key files, native keychains, or exact stdin frames.
- Use zeroizing types where achievable; minimize clones and lifetime.
- Persist only authenticated ciphertext or protected wrapped material.
- Decrypt only after authorization and only the minimum scope.
- Never pass secrets through argv, shell commands, plaintext temp files, logs, audit, analytics, crash reports, or broad events.
- Redact output using literal `[REDACTED]` where compatibility requires.
- Destroy/zeroize best effort on lock, revoke, shutdown, and error paths.

## Honest limits

Rust reduces but does not eliminate copies from allocators, OS/keychains, terminals, process environments, swap, crash artifacts, webviews, child processes, and CPU registers. Document residuals rather than claiming impossibility.
