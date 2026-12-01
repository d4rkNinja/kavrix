# Kavrix packaging requirements

**Status: requirements only.** Kavrix does not currently implement native
packaging, artifact generation, installation, upgrade, rollback, code signing,
provenance generation, or release publication. The CI release build is a compile
check; it is **not** a distributable artifact and must not be described as one.
There are currently no packaging commands to run.

This file records acceptance requirements for a future packaging implementation.
It is not user-facing installation documentation and does not authorize a release.

## Future artifact acceptance requirements

A packaging proposal must not be considered complete until the following are
implemented and evidenced on the intended platforms.

### Provenance and reproducibility

- Build every artifact from a clean, tagged source tree with the pinned Rust
  toolchain and the committed `Cargo.lock`.
- Record the source commit, artifact version, target triple, compiler version,
  build timestamp policy, and build environment in tamper-evident metadata.
- Make builds reproducible where the platform toolchain supports it. Any remaining
  nondeterminism must be identified, justified, and checked byte-for-byte where possible.
- Generate a software bill of materials and keep dependency audit and `cargo deny`
  gates green for the exact locked inputs used in the artifact.
- Sign artifacts or checksums with a reviewed key-management process and generate
  verifiable build provenance before public distribution. The signing mechanism is
  not yet selected.

### Artifact contents

- Include only the intended single kavrix executable, required licenses, and
  reviewed user-facing documentation or metadata.
- Exclude source-only test fixtures, `test-only support code`, coverage data, caches,
  temporary files, environment files, local state, secret-bearing examples, and
  build intermediate output.
- Never include plaintext portable keys, passphrases, recovery keys, device tokens,
  root/group/item keys, decrypted credential data, or realistic secret fixtures.
- Use unambiguous artifact names containing the Kavrix version and target triple.
  Archive formats and any installer formats remain undecided.
- Preserve executable bits and platform-required metadata without relying on a
  permissive umask or post-hoc permission correction.

### Platform evidence

- Define the supported operating-system/architecture matrix explicitly before
  publishing anything. A build on one platform is not evidence for another.
- Unpack or install each artifact in a clean environment and verify the artifact
  digest against the build output before execution.
- Run at minimum `--version` and `--help` smoke checks and verify expected exit
  codes on every claimed platform.
- Exercise installation, upgrade, downgrade or rollback, repeated installation,
  and removal behavior on real platform environments before those behaviors are
  documented or advertised.
- Verify file ownership and permissions, symlink handling, path traversal rejection,
  and behavior when a destination already exists. These checks must fail closed.
- Record macOS and Windows signing/notarization or trust requirements before
  claiming those artifacts are ready for general use. No such support exists today.

### Release boundary

- Publication requires explicit owner authorization, an exact version and target,
  immutable artifacts, checksums, verified provenance, and a rollback plan.
- CI must not publish artifacts as a side effect of ordinary pull-request or branch
  validation.
- Packaging evidence must distinguish compile success from installer correctness,
  upgrade correctness, rollback correctness, and runtime smoke verification.
- Migration and operator documentation may describe only behavior that has actually
  been implemented and tested; planned packaging formats must remain labeled as planned.

## Current state

The `packaging/` directory contains no implementation. This document must be updated
when concrete formats, signing mechanisms, target matrices, or installer behavior are
chosen, and those entries must remain marked as planned until observable platform tests
pass.
