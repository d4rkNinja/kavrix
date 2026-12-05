# Performance baseline

Recorded on 2026-12-05 on the development host (macOS arm64, 10 logical CPUs,
16 GB memory, Rust 1.100.0). These are the state before the optimization wave
described in `optimization-report.md`. No production vault or secret was used.

## Measurement method

- CLI: release binary `target/release/kavrix`, 15-20 iterations per command,
  wall-clock time from process spawn to exit, stdout/stderr discarded. The
  host process-spawn floor measured with `/usr/bin/true` was about 1.6 ms
  median during the same session.
- Frontend: `npm run build` production output, raw and gzip asset sizes.
- Binary: `target/release/kavrix` size on disk.
- Storage: code-path audit of `FileDatabaseStore` call sites in one unlock,
  one authenticated read, and one credential mutation. The container is a
  single encrypted file, so each read is a full bounded file read plus strict
  JSON parsing.

The CLI numbers are noisy on a busy developer host; use the median and repeat
with `python3 scripts/bench-cli.py` on an idle host for comparison.

## CLI startup baseline

| Command | Median | p95 | Min |
|---|---:|---:|---:|
| `kavrix --help` | 6.30 ms | 7.09 ms | 5.05 ms |
| `kavrix --version` | 5.44 ms | 6.83 ms | 4.76 ms |
| `kavrix project --help` | 5.55 ms | 6.28 ms | 4.89 ms |
| `kavrix env --help` | 5.57 ms | 6.23 ms | 4.99 ms |
| `kavrix run --help` | 5.22 ms | 6.01 ms | 4.87 ms |
| `kavrix doctor --help` | 5.05 ms | 6.59 ms | 4.82 ms |
| `/usr/bin/true` (spawn floor) | 1.56 ms | 2.84 ms | 1.30 ms |

Baseline behaviour: `kavrix::run` composed the full `AppContext` before clap
parsed the command line, so every help/version invocation built the complete
service registry even though it dispatched nothing.

## Frontend bundle baseline

| Asset | Raw | Gzip |
|---|---:|---:|
| `dist/assets/index-*.js` (single startup chunk) | 989.52 kB | 286.28 kB |
| `dist/assets/index-*.css` | 228.82 kB | 33.88 kB |

Every screen was statically imported from `App.tsx`, including Usage,
Security, Storage, Notes, Templates, Vault workspace, onboarding, and unlock.

## Binary and build artifact baseline

| Artifact | Size |
|---|---:|
| `target/release/kavrix` | 19,565,360 bytes (19 MB) |
| `target/release` | 1.5 GB |
| `target/debug` | 8.2 GB |
| `desktop/frontend/dist` | 1.3 MB |

The release profile is `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`,
`panic = "unwind"`, `strip = "symbols"`, `overflow-checks = true`.

## Storage read baseline

`FileDatabaseStore` reads and parses the whole encrypted container for every
port call. Before this wave:

| Operation | Container reads |
|---|---:|
| `CredentialService::unlock` | 3 (database, vault list, selected vault) |
| `CredentialService::authenticated_payload` | 2 (database, vault) |
| One credential mutation | 5 (payload read pair, update, anchor read pair) |
| `publish_anchor_after_commit` | 2 (database, vault list) |

These counts are structural from the call sites, not timing estimates. Every
read is followed by authentication before plaintext is accepted.
