# User journeys

Statuses use: **legacy** for pinned 0.3.4 behavior, **target** for the approved revised product, and **current Rust** for the scaffold.

## Beginner journeys

### J1 — Initialize and create first credential

1. Run `kavrix init` or launch the interface.
2. Choose default local encrypted storage without learning profiles.
3. Enter a strong passphrase through a protected prompt.
4. Create a default vault and recovery kit.
5. Add a credential named `openai` through `kavrix add openai` or guided credential creation.
6. Verify it appears masked in `kavrix list` / credential list.

Legacy: supported but exposes context/service/item complexity in advanced flows.  
Target: same outcome with simplified terminology and automatic default vault.  
Current Rust: route exists; workflow fails closed as unimplemented.

### J2 — Use a credential in a command

1. Run `kavrix run --secret OPENAI_API_KEY=openai -- curl …` or guided equivalent.
2. Kavrix authenticates, evaluates authorization, decrypts only the selected value, injects it into exactly one child environment, and redacts captured output.
3. The child exit code/signal is preserved.

Legacy: shipped. Target: preserved and easier to authorize. Current Rust: scaffolded only.

### J3 — Apply a basic restriction

1. Choose a credential.
2. Select a preset such as “allow this executable,” “require confirmation,” “allow one operation,” or “deny plaintext reveal.”
3. Kavrix creates a reusable policy bound to stable credential identity.
4. `policy check`/`explain` demonstrates the decision without decrypting.

Legacy: powerful but advanced flags are exposed directly. Target: presets plus advanced rules. Current Rust: scaffolded only.

### J4 — Create recovery backup

1. During onboarding or later, create a recovery kit with independent passphrase.
2. Verify the kit.
3. Store it separately.
4. Create an encrypted backup and verify it.

Legacy: shipped with separate commands. Target: guided and clearer. Current Rust: scaffolded only.

## Advanced journeys

### J5 — Manage multiple vaults

Create isolated vaults, list safe metadata, select a default, lock/unlock, inspect integrity, and remove only after explicit confirmation.

### J6 — Structure a credential

Create a Login/Database/API-key/cloud/SSH/custom credential with typed fields, notes, tags, expiry, and rotation metadata. Use field-level authorization and injection.

### J7 — Authorize exact operations

Create policies using command allowlists, executable hashes, exact argv vectors, working-directory restrictions, TTL, use limits, confirmation, environment mappings, and explicit denies. Simulate and explain before use.

### J8 — Issue temporary access

Create a grant with expiry, maximum uses, exact command/operation constraints, inspect remaining uses, revoke it, and verify concurrent consumption cannot exceed the limit.

### J9 — Run an AI agent safely

Configure named agent permissions in a project file, validate/dry-run, launch the agent without vault credentials, let it request operations through the broker, inject directly into the authorized child, enforce live denies/session budgets, and inspect activity.

### J10 — Recover encrypted data

Verify backup/recovery kit integrity, authenticate owner or recovery material, restore database ciphertext, then restore firewall state while discarding archived grants and never silently accepting rollback anchors.

### J11 — Migrate legacy data

Inspect a legacy v2 or database-container profile, dry-run the context/service/item-to-credential/folder mapping, report conflicts, verify backup, migrate atomically where supported, and preserve stable authorization bindings or explicit mappings.

## Interface journeys

### CLI automation

Use stable exit codes, exact stdin-frame contracts, compact JSON, dry-runs, and machine-readable errors. Never pass secrets in argv.

### TUI operation

Browse vaults/credentials/policies/grants/activity, use command palette, masked input, explicit reveal, idle lock, themes, reduced motion, and terminal-safe output.

### Desktop operation

Use guided vault/credential/policy/agent/activity/settings workflows through typed Tauri IPC. Rust validates every privileged operation. Closing a window is not vault locking.
