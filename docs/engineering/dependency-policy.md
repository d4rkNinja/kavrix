# Dependency policy

Use exact versions and one committed lockfile. Minimize enabled features/transitives. Evaluate license, maintenance, MSRV/edition compatibility, platform support, synchronous architecture fit, security advisories, binary size/startup cost, and necessity. Prefer versions with ecosystem scrutiny; avoid floating/latest/unbounded requirements.

Security-critical dependencies require reviewed implementation and replacement risk assessment. Do not add async runtimes, web frameworks, databases, keychain crates, terminal crates, or UI frameworks until the owning architecture decision approves them. `cargo audit` and `cargo deny` are release gates.
