# Independent review checklist

- [ ] Single owning service for each operation
- [ ] No interface bypass of validation/authorization
- [ ] No plaintext secret leakage in logs/output/audit/events/errors
- [ ] Authorization before decrypt/reveal/spawn
- [ ] Explicit deny/expiry/revocation/exhaustion behavior correct
- [ ] Transactions/revisions/concurrency correct
- [ ] Cancellation and cleanup correct
- [ ] Input/output/resource bounds enforced
- [ ] Compatibility evidence/fixtures adequate
- [ ] Platform claims backed by native evidence
- [ ] Docs/status honestly reflect implementation
