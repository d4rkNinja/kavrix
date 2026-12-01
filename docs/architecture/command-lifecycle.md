# Command lifecycle

1. `src/main.rs` calls `kavrix::run()`.
2. `src/lib.rs` builds an invocation-scoped context through `bootstrap()` and
   passes process arguments to `cli::run`.
3. Bare non-interactive invocation renders root help. Bare interactive invocation
   is reserved for the future onboarding/TUI workflow and currently fails with
   an explicit typed unimplemented error.
4. `cli::parser` uses the centralized clap tree from `commands::root_command`,
   extracts the canonical executable leaf, and resolves `CommandRoute`.
5. `cli::dispatcher` builds a secret-free `CommandInvocation` containing the
   canonical path, argument-presence keys, and JSON intent—not raw secret or
   child-command values.
6. The leaf folder's `command.rs` adapts the invocation to its owning feature
   service. Phase 1 services fail closed as explicitly unimplemented, except
   for implemented introspection such as `frames`.
7. `cli` renders stdout only from `CommandOutcome` and errors through the stable
   human or JSON envelope. Business services never print directly.

Command folders are nested by route. Every executable leaf owns `args.rs` and
`command.rs`; `output.rs` is optional only for real command-specific rendering.
