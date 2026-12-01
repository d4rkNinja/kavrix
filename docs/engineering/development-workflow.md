# Development workflow

1. Read `AGENTS.md`, source-of-truth rules, relevant feature spec, architecture rules, and applicable skill.
2. Confirm feature IDs, status, dependencies, compatibility evidence, and unresolved decisions.
3. Plan contracts before implementation.
4. Implement/extend the shared service first.
5. Validate service behavior before interface adapters.
6. Integrate interfaces only after contracts stabilize.
7. Run gates and feature-specific evidence.
8. Update docs, matrices, status, and `docs/engineering/validation-evidence.md` in the same change.

Do not create branches, push, tag, publish, or alter legacy evidence unless explicitly authorized.
