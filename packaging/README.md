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

- Include only the intended synchronized `kavrix` console executable and
  `kavrix-desktop` windowed executable approved by ADR 0010, plus required
  licenses and reviewed user-facing documentation or metadata.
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
`desktop/windows/hooks.nsh`. The installer treats the windowed
`kavrix-desktop` executable as the main desktop binary because Cargo's
`default-run` metadata explicitly identifies it in this multi-binary package.
Shortcuts and the installer finish action launch that executable directly;
they must not use the console CLI/TUI executable or pass a command-route
argument. Under ADR 0010, the same installer also embeds the synchronized
`kavrix.exe` console binary beside `kavrix-desktop.exe`. Both are versioned
build artifacts of the same package, not independently managed CLI installs.
The installer hook refuses installation or removal when the installed CLI
executable is in use rather than terminating a possible managed credential-
injection parent. Native install, shortcut, CLI-onboarding, in-use-refusal,
and removal evidence is recorded in `docs/engineering/validation-evidence.md`.

Earlier shortcut and silent-install evidence was recorded for an older
artifact that packaged `kavrix.exe desktop`. That evidence is stale and does
not apply to the current `kavrix-desktop` installer. Signed updater
installation, downgrade/rollback behavior, interactive-installer copy review,
cross-platform packaging, and distributable-release provenance remain
unverified until evidenced separately.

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

Tag-driven release automation validates that the tag, root Cargo package,
Tauri application metadata, and approved desktop frontend package all carry
the same semantic version before building signed updater artifacts. It also
requires a matching `CHANGELOG.md` section and uses that section as both the
GitHub release body prefix and the updater manifest notes consumed by the
desktop What's New/update dialogs.

## Updater signing secrets

Generate the updater keypair outside the repository and protect it with a
strong password. On Windows PowerShell, for example:

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.kavrix"
npx --yes @tauri-apps/cli@2.13.0 signer generate -w "$env:USERPROFILE\.kavrix\kavrix-updater.key"
```

Configure these GitHub Actions secrets before running a version-tag release:

- `TAURI_SIGNING_PRIVATE_KEY`: the exact contents of the generated
  `kavrix-updater.key` file. Never commit this file or paste it into source,
  issues, pull requests, logs, or documentation.
- `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`: the key password, if one was set.
  Leave the secret unset only for an unprotected key; unprotected keys are not
  recommended for production.
- `TAURI_UPDATER_PUBKEY`: the exact contents of the generated
  `kavrix-updater.key.pub` file. This is public verifier material, but it is
  still injected at build time so local unsigned/test builds honestly report
  that signed updater support is not configured.

Losing the private key or password means future update packages cannot be
signed for the same verifier key. Rotating keys requires an explicit release
and migration decision; it is not automatic.
