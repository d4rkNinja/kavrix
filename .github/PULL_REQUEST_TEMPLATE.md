## What changed

Describe the user-visible behavior and why this approach is appropriate.

## Security impact

Describe affected trust boundaries, secret-handling paths, dependency direction,
and failure behavior. Write `None` only when the change cannot affect them.

## Verification

`scripts/verify-foundation.sh` runs the full local single-package gate. If it is
not used, run the equivalent commands individually.

- [ ] `cargo fmt --all -- --check`
- [ ] `python3 -B scripts/check-module-boundaries.py`
- [ ] `cargo check --locked --all-targets`
- [ ] `cargo clippy --locked --all-targets -- -D warnings`
- [ ] `cargo test --locked`
- [ ] `cargo build --locked --release`
- [ ] `cargo audit --file Cargo.lock`
- [ ] `cargo deny --locked check all`
- [ ] New behavior has positive and negative/adversarial tests
- [ ] Real MongoDB/keychain/platform integration gates ran when the change affects them
- [ ] No real secrets or secret-bearing logs are included
- [ ] Documentation, packaging, platform-support, and implementation-status claims are limited to verified behavior
