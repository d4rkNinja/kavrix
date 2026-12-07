# Implementation phases and acceptance gates

Use `docs/product/roadmap.md` for product-level narrative. This file defines migration gates.

| Phase | Gate |
| --- | --- |
| 0 Foundation | docs/rules/.factory skills/droid pipelines/matrices complete; no implementation claims |
| 1 Rust foundation | architecture gates pass; Tauri spike/ADR; CLI harness |
| 2 Security infrastructure | crypto vectors/fixtures/tamper/canaries pass |
| 3 Storage | local integration and real MongoDB transaction evidence where claimed |
| 4 Credential/vault | legacy fixture reads, migration dry-run, history preservation |
| 5 Key/recovery/session | protected-file, recovery, native keychain evidence |
| 6 Authorization | policy/grant matrix, concurrency, deny precedence, audit redaction |
| 7 Execution/agent | real child/broker/process evidence on claimed platforms |
| 8 Data | import/export/backup/restore/migration round trips and rollback tests |
| 9 Interfaces | parity matrix evidence for CLI/TUI/desktop shared outcomes |
| 10 Hardening | release gates, packaging, update authenticity, performance, security review |

No phase is complete when code merely compiles. Each gate requires recorded evidence and unresolved limitations.
