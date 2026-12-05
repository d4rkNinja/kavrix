# Vault modes and developer workflows

## Purpose

A Kavrix vault has two peer workspaces over the same encrypted security boundary:

- **Credentials** for ordinary secret management (items, templates, custom fields, folders, tags, notes, history, reveal policy).
- **Projects** for developer environments (projects, dynamic environments, direct encrypted values, credential references, `.env` import, comparison, validation, history, managed execution).

Projects are not credential folders, environments are not tags, and neither mode is a separate vault. Profiles remain storage-routing mechanisms and do not become an everyday organizational layer.

## Mode semantics

Vault mode is presentation state. It selects the workspace UI; it never changes cryptographic authority, the active profile, the active vault, storage connections, or permissions, and it never re-encrypts data. Both modes operate inside the same unlocked vault context.

Switching modes must:

- preserve the selected vault and authentication;
- keep mode-specific navigation state separate;
- mask revealed secret values and clear pending plaintext editor state;
- protect unsaved changes with an explicit prompt;
- ignore stale asynchronous responses from the other mode.

Only a non-secret mode preference may be persisted (for example a frontend preference). No mode state is stored in the encrypted vault, and no mode switch creates a second database connection.

## Credentials workflow

Select a vault, stay in Credentials, then manage credentials, folders, tags, notes, templates, history, access, and usage through the existing shared `CredentialService`. Ordinary credential commands never require `--project` or `--env`.

## Projects workflow

Select a vault, switch to Projects, then:

1. Create a project (name required; description, icon, and color optional).
2. Create any number of dynamically named environments (`dev`, `customer-demo`, `worker`, ... are examples, not an enum).
3. Add variables as direct encrypted values or as references to credential fields in the same vault.
4. Import a `.env` file after a sanitized preview and an explicit conflict strategy.
5. Compare and validate environments; inspect bounded revision history.
6. Preview and run a managed child command with one or more ordered environments.
7. Inspect usage and execution traces in both modes.

Environment names never determine authorization. An environment called `prod` is not automatically protected; protection comes from stored policy and the referenced credential's own restrictions.

## Managed execution

The primary model is a temporary, single-command, process-scoped injection:

```bash
kavrix run -v work -p karnsha -e dev -- npm run dev
```

Kavrix resolves the project and ordered environments, validates authorization and references, resolves the executable and working directory, constructs a minimal child environment, launches the child shell-free, monitors it, records a redacted execution trace, and releases runtime resources. It never writes a temporary plaintext `.env`, never evaluates shell activation, and never mutates the parent shell environment.

Execution is process hygiene, not sandboxing. A child process (or an authorized agent that can modify application code) can disclose values it receives. Detached descendants and same-user process inspection cannot always be terminated or prevented; see `docs/security/runtime-secret-injection.md`.

## Interface expectations

CLI, Ratatui, and the Tauri/React desktop all call the same Rust services. Presentation may differ; business rules, authorization, encryption, resolution, and usage recording may not be duplicated. Interface availability and evidence limits are tracked in `docs/features/project-environment-management.md`, `docs/features/usage-observability.md`, and `docs/product/feature-catalog.md`.
