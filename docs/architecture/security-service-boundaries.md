# Security-service boundaries

**Status:** implemented initial service split for Features 10/11.

## SecurityService

`SecurityService` provides fixed-suite information, read-only structural inspection, and active integrity verification. It does not implement encryption or key serialization. It delegates authenticated verification to `KeyService` and returns secret-free DTOs.

## KeyService

`KeyService` owns owner/share key lifecycle workflows and composes profile resolution, protected filesystem access, database-store opening, owner-slot verification, catalog/vault verification, key-file codecs, and revision anchors.

## CredentialService and VaultService

Credential and vault services remain the owners of their domain mutations. They publish authenticated revision anchors after committed mutations using shared anchor helpers. KeyService does not mutate credentials or vault membership.

## Out-of-scope boundaries

Recovery-slot creation/use/revocation belongs to Feature 12. Authorization policy evaluation belongs to Feature 13. This phase defines security integration points but does not implement either engine.
