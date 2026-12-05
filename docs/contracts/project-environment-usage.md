# Project, environment, execution, and usage contracts

## Shared service operations

`ProjectService` (over `CredentialService` read/mutation ports):

- `create(vaultId?, name, description?, icon?, color?) -> { projectId, projectRevision, vaultRevision }`
- `list(vaultId?, query?) -> ProjectSummary[]`
- `get(vaultId?, projectRef) -> { summary, environments }`
- `update(vaultId?, projectRef, expectedRevision, name?, description?, icon?, color?) -> receipt`
- `rename(vaultId?, projectRef, newName) -> receipt`
- `remove(vaultId?, projectRef, confirmationName) -> receipt`
- `duplicate(vaultId?, projectRef, newName, copyDirectValues, explicitlyAuthorized) -> receipt`
- `set_default_environment(vaultId?, projectRef, environmentRef?) -> receipt`

`EnvironmentService`:

- `create / list / get / remove / update_metadata / clone_environment`
- `add_variable / update_variable / remove_variable`
- `preview_dotenv_import / import_dotenv(strategy: reject|skip|replace)`
- `compare(vaultId?, projectRef, leftRef, rightRef)`
- `validate(vaultId?, projectRef, environmentRef, strict)`
- `resolve_authorized(vaultId?, projectRef, orderedEnvironmentRefs, confirmed) -> resolved variables (internal)`

`ExecutionService`:

- `preview(...)` (secret-free resolution summary)
- `run_managed(ManagedRunRequest) -> ManagedRunResult`
- `execute_operation(...)` (single authorized operation path)

`UsageService`:

- `list_events(UsageListRequest) -> { events, nextCursor }`
- `list_executions(UsageListRequest) -> ExecutionSummary[]`
- `get_execution(vaultId?, executionId) -> { summary, timeline, ... }`
- `statistics(vaultId?) -> aggregate counts`
- `append_event(...)` / `upsert_execution(...)` (internal writers)

## Request/response rules

- Requests are typed and reject unknown fields.
- References accept stable IDs or exact names where documented; ambiguity fails closed.
- Mutations are revision-checked and return the new environment/project and vault revisions.
- Responses never include direct environment values or referenced credential values. Resolution results are internal to the authorized execution boundary.
- Usage responses contain metadata only, ordered deterministically, with bounded pagination.
- Errors are typed (`validation`, `not-found`, `conflict`, `authorization-denied`, `confirmation-required`, `unsupported`, `internal`, ...) with safe messages.

## CLI families

- `project create|init|list|show|edit|rename|remove|duplicate|default-env`
- `env create|list|show|edit|rename|remove|clone|compare|validate|import|variable ...`
- `run [--vault] [--project] [--env ...] [--dry-run] [--json] [--timeout-ms] -- <executable> [args...]`
- `usage list|show|stats ...`

Secrets are supplied only through masked prompts, protected files, or the documented stdin-frame contract, never ordinary argv.

## Desktop IPC

Registered Tauri commands: `project_list/get/create/update/remove/duplicate/set_default_environment`, `environment_list/get/create/update/remove/clone/import_preview/import/compare/validate`, `environment_variable_add/update/remove`, `execution_run`, `usage_list/stats/get_execution/trace`. Each has an explicit capability permission and delegates to the same service. See `docs/contracts/desktop-commands.md`.

## Invariants

- One package, one executable, one shared engine.
- No interface reimplements validation, authorization, encryption, resolution, execution, or usage recording.
- No generic decrypted-environment endpoint and no unrestricted process-control endpoint.
- Environment names never determine authorization.
