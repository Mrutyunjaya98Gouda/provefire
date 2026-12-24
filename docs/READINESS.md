# Readiness

**Beta, not released.** State of 24 December 2026. There has been no independent security review.

| Gate | State | Evidence, or what is missing |
|---|---|---|
| 1. Function | Passed | Every feature in the README was run: [`lab/`](../lab), 12 tests from Atomic Red Team ([results](../lab/results-atomic.json)). What does not exist is listed under "What it does not do" |
| 2. Security | Open | [Threat model](../SECURITY.md), one test for each promise. The review by a second person is missing |
| 3. Safe defaults | Passed | Opens no port, needs a scope, secrets only from the environment, reports only for their owner |
| 4. Tests | Open | Unit, failure, end-to-end and lab tests. Four fuzz tests cover the files and logs that it reads. Go measures statements, not branches: `agent` 83 %, `scope` 77 %, `drill` 77 % |
| 5. Failure | Passed | Killed agent, lost connection, full disk, half-written input, SIEM that refuses or does not answer |
| 6. Build | Passed | One dependency, locked. `build.sh` gives the same bytes twice |
| 7. CI | Open | Runs in the pull request, on Linux x86-64, including the lab. Nothing has run on `main`. The ARM64 file is built and was never started |
| 8. Supply chain | Open | Actions pinned, `govulncheck` in CI, SBOM and checksums from `build.sh`. CodeQL and provenance need a public repository |
| 9. Operation | Open | JSON report, `doctor`, cleanup after a crash. There is no service to run. An upgrade was not tested |
| 10. Performance | Passed | On a cloud machine with 4 cores: 5 ms for each attempt with cleanup. Searching 100 MB of audit log takes 0.07 s and 2 MB of memory (`go test ./internal/agent -run '^$' -bench .`). The wait for the alert decides the length of a run |
| 11. Release | Open | The workflow is written and was never started |
| 12. Documentation | Passed | Quick start followed from a clean clone, configuration, diagram, limits, troubleshooting |
