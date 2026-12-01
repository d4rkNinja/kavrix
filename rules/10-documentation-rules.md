# Rule 10 — Documentation rules

## Documentation-driven development

Documentation is part of the product contract. Feature work is incomplete until the relevant feature specification, application operation, interface contract, compatibility matrix, status, and validation evidence are updated.

## Required distinctions

Every feature document must distinguish:

- legacy shipped behavior;
- legacy internal or incomplete behavior;
- current Rust scaffold behavior;
- current Rust implemented behavior;
- verified behavior;
- planned enhancement;
- deferred/out-of-scope behavior.

Never document an unimplemented command as operational. Never use “production-ready,” “secure,” “complete,” or “verified” as marketing shorthand without evidence.

## Feature specification minimum

Every major feature specification includes:

- unique feature IDs;
- product purpose and user problem;
- implementation status;
- proposed improvements;
- user journeys;
- business rules;
- domain entities;
- request/response contracts;
- validation rules;
- permissions and security requirements;
- CLI/TUI/desktop interactions;
- service dependencies;
- edge cases and failure scenarios;
- compatibility considerations;
- acceptance criteria;
- test scenarios.

## References and traceability

Implementation issues, tasks, tests, and significant commits should reference feature IDs. Documentation references must use exact file paths and stable headings. Do not duplicate long contracts; assign one owner and link to it.

## Release discipline

Do not push, tag, publish, or create releases without explicit user authorization. Release documentation must include platform evidence, migration impact, unresolved limitations, and supply-chain verification.
