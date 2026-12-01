# User personas

## 1. Beginner developer

A developer currently keeps secrets in `.env` files, shell exports, and copied notes. They need a low-friction path to initialize a local encrypted vault, import or create credentials, and run one application without pasting secrets.

Needs: simple commands, masked input, safe defaults, clear recovery, no storage jargon.

Risks: weak passphrases, accidental plaintext reveal, losing recovery material, misunderstanding execution as sandboxing.

## 2. Security-conscious power user

A developer or operator manages multiple environments, isolated vaults, structured credentials, exact executable constraints, rotation metadata, backups, and audits.

Needs: deterministic contracts, exact policies, stable IDs, transaction safety, compatibility evidence, scriptable JSON output.

Risks: overbroad policies, ambiguous names, silent migration changes, unverified platform behavior.

## 3. AI-agent operator

A user runs Claude Code, Codex, or custom automation on real projects. They want the agent to perform specific credentialed operations without receiving unrestricted credentials.

Needs: named permissions, per-operation authorization, broker isolation, bounded sessions, live denies, confirmation, audit visibility.

Risks: confused-deputy use, overbroad allowlists, token leakage, agent output manipulation, assumption that arbitrary commands are intercepted.

## 4. Team-adjacent individual operator

A user may copy full-database share material or backups to another machine but does not have real multi-user collaboration. They need honest sharing caveats and safe transfer workflows.

Needs: encrypted export/import, backup/restore, clear warnings that copied material is not fine-grained or revocable.

## 5. Desktop/TUI user

A user prefers graphical or terminal interaction but expects the same authorization and audit guarantees as the CLI.

Needs: guided workflows, masked input, clear permission explanations, no duplicated or weaker interface logic, explicit lock behavior.

## 6. Future contributor or AI engineering agent

A contributor modifies Kavrix. They need a permanent operating system of rules, skills, feature IDs, contracts, review gates, and migration evidence so they cannot accidentally fork terminology, duplicate services, or fake security behavior.
