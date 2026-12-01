#!/usr/bin/env bash
# Run the complete local Phase 1 single-package validation gate.

set -euo pipefail

if [[ $# -ne 0 ]]; then
    printf 'usage: %s\n' "${0##*/}" >&2
    exit 2
fi

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$ROOT"

if [[ ! -f Cargo.lock ]]; then
    printf 'error: Cargo.lock is missing; locked verification cannot run\n' >&2
    exit 1
fi

run() {
    printf '\n==>'
    printf ' %q' "$@"
    printf '\n'
    "$@"
}

run cargo fmt --all -- --check
run python3 -B scripts/check-module-boundaries.py
run python3 -B scripts/check-docs.py
run npm --prefix desktop/frontend ci
run npm --prefix desktop/frontend run typecheck
run npm --prefix desktop/frontend run lint
run npm --prefix desktop/frontend run test
run npm --prefix desktop/frontend run build
run cargo check --locked --all-targets
run cargo clippy --locked --all-targets -- -D warnings
run cargo test --locked
run cargo build --locked --release
run cargo audit --file Cargo.lock
run cargo deny --locked check all

printf '\nFoundation verification completed successfully.\n'
