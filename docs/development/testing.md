# Testing

Canonical local gates:

```sh
cargo fmt --all -- --check
python3 -B scripts/check-module-boundaries.py
cargo check --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked --release
cargo audit --file Cargo.lock
cargo deny --locked check all
```

`scripts/verify-foundation.sh` runs the same gates.

Current foundational tests cover route catalog count and folder conformance,
nested route parsing, lifecycle, injectable services, typed error envelopes,
redaction, secret-memory behavior, identifiers, validation, paths, duration
parsing, platform detection, and terminal sanitization.

Future workflow tests must include positive, negative, adversarial, corrupted,
interrupted, concurrent, and platform-specific cases. MongoDB claims require a
real transaction-capable integration test. Windows ACL/process claims require
native Windows evidence. Do not weaken assertions or bounds merely to make tests
pass.
