# Build and binary optimization

Analysis of the release profile, dependency weight, and build artifacts for
the single `kavrix` package. Measurements are in `benchmark-results.md`.

## Current release profile

```toml
[profile.release]
opt-level = 3
lto = "thin"
codegen-units = 1
panic = "unwind"
strip = "symbols"
overflow-checks = true
```

Each setting is deliberate:

| Setting | Decision | Reason |
|---|---|---|
| `opt-level = 3` | keep | Fastest generated code; build time is acceptable for one package. |
| `lto = "thin"` | keep | Most of fat LTO's cross-crate inlining at a fraction of the link time. Fat LTO was not adopted without a measured win. |
| `codegen-units = 1` | keep | Maximum inlining within the crate; already the strongest setting. |
| `panic = "unwind"` | keep | Unwinding runs destructors, which zeroize secret buffers. `panic = "abort"` would skip that on panic, so the size win is not worth the secret-handling cost. |
| `strip = "symbols"` | keep | Removes symbols from the shipped binary; keeps separate debug builds unaffected. |
| `overflow-checks = true` | keep | Arithmetic on revisions, offsets, and bounds fails closed instead of wrapping. This is a security choice, not a performance oversight. |

No profile change was made in this wave: the existing profile already enables
the settings that matter for this package, and the remaining candidates
(fat LTO, panic abort, dropping overflow checks) each trade a security or
build-time property for a small, unmeasured gain.

## Dependency weight

The binary links `tauri`, `mongodb`, `ratatui`, `arboard`, `rfd`, and
`dialoguer` unconditionally because the architecture requires exactly one
executable that serves CLI, TUI, and desktop IPC. That is an architectural
cost, not an accident.

Potential reductions, each needing its own decision record:

- Feature-gate the desktop/IPC stack so CLI-only builds skip Tauri codegen.
  This changes packaging and the "one executable" build story, so it was not
  done unilaterally.
- Trim default features on `mongodb` and `tauri` after checking which are
  actually used. This needs a full build and integration verification.

## Artifacts and disk hygiene

| Artifact | Size |
|---|---:|
| `target/release/kavrix` | 19,270,176 B |
| `target/release` | 1.5 GB |
| `target/debug` | 9.7 GB |
| `desktop/frontend/dist` | 1.4 MB |

`target/` dominates disk usage. Per the repository build-artifact rules, it is
regenerable output and may be cleaned with `cargo clean` when no build, test,
or running desktop binary is using it. No user vault, key file, recovery kit,
profile, or global dependency cache is part of that cleanup.

## Incremental build cost

A release rebuild after the optimization edits took 2m 01s on this host. A
full clean release build is substantially longer, which is why profile
experiments (such as fat LTO) are only worth running when a measurement plan
is agreed first.

## Startup versus binary size

Process startup is dominated by dynamic loading and runtime initialization,
not by the crate's own help text. The measured spawn floor (`/usr/bin/true`,
1.30 ms median) is a large share of the 4.5 ms help/version time. The
remaining CLI work was reduced by lazy bootstrap; further gains from binary
size alone would be marginal and should be measured before being claimed.
