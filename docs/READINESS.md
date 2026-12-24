# Readiness

**Not ready.** State of 23 December 2026.

| Gate | State | Evidence, or what is missing |
|---|---|---|
| 1. Function | Open | Tests from Atomic Red Team can be converted, none has been run. The rest works with placeholders |
| 2. Security | Open | [Threat model](../SECURITY.md) with tests. No review by a second person |
| 3. Safe defaults | Passed | Opens no port, needs a scope, secrets only from the environment |
| 4. Tests | Open | Unit, failure and end-to-end tests, `lab/`. Branch coverage was not measured. Only the drill parser is fuzzed |
| 5. Failure | Open | Killed agent, lost connection and wrong SIEM login are tested. A full disk is not |
| 6. Build | Passed | `go build`, one dependency, locked in `go.sum` |
| 7. CI | Open | The workflow runs in the first pull request. It has not run on `main` |
| 8. Supply chain | Open | No CodeQL, SBOM or provenance yet |
| 9. Operation | Open | Cleanup after a crash is tested. No upgrade test |
| 10. Performance | Open | Not measured |
| 11. Release | Open | None |
| 12. Documentation | Open | Written. The quick start was followed from a clean clone. There is no diagram or contribution guide |
