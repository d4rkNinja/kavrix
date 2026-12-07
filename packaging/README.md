# Kavrix packaging requirements

**Status: local development packaging only.** Kavrix has an initial Windows
NSIS installer path for local test artifacts. It does not implement release
publication, code signing, provenance generation, reproducible release builds,
a supported target matrix, upgrade/downgrade coverage, or rollback. The
resulting installer is **not** a distributable release artifact and must not be
described as one.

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
  Windows local development packaging currently uses NSIS; archive formats,
  MSI, and installer formats for other platforms remain undecided.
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

The implemented local development surface is limited to the Windows NSIS
configuration in `desktop/tauri.conf.json` and installer hooks in
`desktop/windows/hooks.nsh`. Kavrix remains one executable with explicit
interface routes, so installer-created Start Menu/Desktop shortcuts and the
installer finish action are configured to invoke `kavrix.exe desktop` rather
than the bare CLI/TUI route.

A Windows silent-install smoke test verified that the generated shortcuts used
the installed executable with the `desktop` argument, that the installed binary
opened a responding native `Kavrix` window, and that uninstall removed the test
installation, shortcuts, and per-user uninstall registry entry. This is evidence
for one unsigned x64 Windows test artifact only. It is not evidence for MSI,
macOS, Linux, signing, upgrade, downgrade, rollback, reproducibility,
publication, interactive installer copy review, or production vault workflows.

For an unsigned local Windows test bundle, run:

```powershell
powershell -ExecutionPolicy Bypass -File packaging/build-windows-local.ps1
```

The script is specific to this repository's nonstandard single-package layout
(`desktop/tauri.conf.json` with the only Cargo package at the repository root).
It creates a temporary hardlink/junction bridge required by Tauri CLI 2.13.0,
runs the production frontend build, compiles with `custom-protocol`, creates
the NSIS bundle, and removes the bridge in `finally` cleanup. It refuses to
overwrite pre-existing `desktop/Cargo.toml` or `desktop/target` paths. The
script does not sign, publish, install, or validate release provenance.
