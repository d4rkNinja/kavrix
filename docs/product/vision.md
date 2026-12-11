# Product vision

Kavrix is a production-oriented, local-first secrets firewall for developers, applications, scripts, and AI agents. It is not merely a password store and not merely a launcher. Its central promise is controlled use: credentials remain encrypted at rest, are decrypted only for explicitly authorized operations, and are delivered only to the authorized target with a security-relevant activity trail.

## Long-term product outcome

A user can start with a simple encrypted vault and gradually adopt stronger controls without learning internal cryptography or storage architecture:

1. initialize Kavrix;
2. create or import a credential;
3. find and inspect it safely;
4. inject it into one command;
5. apply a simple restriction;
6. create recovery material.

An advanced user can isolate vaults, choose file or zero-knowledge MongoDB storage, create structured credentials, bind exact argv operations, issue consumable grants, broker AI-agent operations, inspect activity, automate workflows, and recover encrypted databases.

## Product commitments

- **Local-first:** no Kavrix cloud account, hosted service, telemetry requirement, or mandatory server.
- **Zero-knowledge storage:** storage backends store authenticated ciphertext and minimum routing metadata only.
- **Authorization before release:** policies, grants, and agent permissions are evaluated before decryption/reveal/spawn.
- **Progressive disclosure:** simple paths are simple; advanced controls are explicit and guided.
- **One engine:** CLI, Ratatui TUI, and Tauri/React desktop share one Rust business engine.
- **Compatibility with evidence:** the legacy 0.3.4 implementation is migration evidence; compatibility claims require fixtures and tests.
- **Honest security:** process injection is not sandboxing; audit is bounded; host compromise is outside the protection claim.

## Non-goals for the current product scope

The following are explicitly deferred and must not be represented as existing capabilities:

- hosted Kavrix cloud or automatic synchronization;
- multi-user collaboration, enterprise RBAC, recipient-based sharing;
- full OS sandboxing or arbitrary agent command interception;
- hardware security key integration;
- MCP server integration;
- remote administration.

## Product generations

### Legacy generation

The pinned legacy implementation is the Node.js/TypeScript `kavrix@0.3.4` CLI at commit `b98c9fc`. It is authoritative evidence for compatibility and user data formats. It is not the target implementation architecture.

### Rust target generation

The target is one Rust Cargo package and one shared application engine. ADR 0010 approves exactly two thin entry-point executables over that engine: the `kavrix` console CLI/TUI and the `kavrix-desktop` windowed desktop shell. The current branch contains a Phase 1 command/service foundation plus an implemented but unverified KAV-ONB-001 onboarding workflow. It is a development preview and must not be described as production-ready or a compatible replacement.
