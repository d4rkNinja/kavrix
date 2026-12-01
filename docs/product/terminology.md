# Canonical product terminology

This is the user-facing terminology contract. Documentation, CLI help, TUI labels, desktop copy, errors, and feature specs use these terms. Internal implementation names may differ only where legacy compatibility requires them.

| Canonical term | Meaning | Migration notes |
| --- | --- | --- |
| Vault | Independently encrypted collection of credentials | Legacy multi-vault database containers map naturally; legacy v2 single-vault stores are compatibility sources |
| Credential | A secret or collection of related secret values | Legacy flat names and structured items become credentials |
| Folder | Optional organizational grouping | Legacy context/service paths become folder paths or preserved metadata; folders are not mandatory |
| Field | Named typed property belonging to a credential | Legacy fields remain fields with stable keys/identities |
| Policy | Reusable authorization rule | Legacy permission entries become policies |
| Grant | Temporary and revocable authorization | Legacy grant records remain grants |
| Agent | External automated system requesting authorized operations | Existing agent configurations and broker model remain |
| Session | Bounded authenticated application or broker session | Distinguish vault unlock sessions and agent broker sessions |
| Activity | Security-relevant event history | User-facing label over the audit engine |
| Storage profile | Advanced storage connection configuration | Legacy datastore profile; never a secret store |
| Recovery kit | Independently protected recovery material | Legacy recovery kit formats remain compatibility artifacts |

## Retired mandatory concepts

Users must not be required to create a context, service, or item before storing a secret. `Context`, `Service`, `Item`, `Entry`, and `Record` are not independent beginner-facing product concepts. They may appear in migration docs when describing legacy data.

## Labels versus identities

- Display names and folder paths are labels.
- Credential IDs, field IDs, vault IDs, grant IDs, policy IDs, and profile IDs are stable identifiers.
- Authorization must prefer stable IDs. Human-friendly names may be convenience resolution inputs but must fail closed on ambiguity.

## Interface language rules

- Use “reveal” for plaintext display and “copy” for clipboard transfer; both are explicit authorized actions.
- Use “lock” for cryptographic destruction/clearing of unlock material, not merely closing a window or hiding a screen.
- Use “activity” in ordinary user workflows; “audit” may remain in technical contracts and advanced CLI compatibility.
- Use “storage profile” only in advanced settings; beginners should see “local encrypted vault storage” by default.
