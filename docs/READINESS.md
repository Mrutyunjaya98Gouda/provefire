# Readiness

**Beta.** State of 24 December 2026. A second Claude session, which had not built it, attacked version 0.1.0 and found and fixed 21 faults. There has been no independent security review by people. The interface in the browser (0.2.0) had its own separate review by another Claude session: 14 faults, all fixed. So did the blind spot finder (0.3.0): 15 faults, all fixed. Each has a test that failed before the fix, except one about the names of results.

| Gate | State | Evidence, or what is missing |
|---|---|---|
| 1. Function | Passed | Every feature in the README was run: [`lab/`](../lab), 12 tests from Atomic Red Team ([results](../lab/results-atomic.json)). What does not exist is listed under "What it does not do" |
| 2. Security | Passed, without a review by people | [Threat model](../SECURITY.md), one test for each promise. Nearly all faults of the two reviews have a test that failed before the fix |
| 3. Safe defaults | Passed | Opens no port except on this computer for `provefire ui`, needs a scope, secrets only from the environment or typed into the interface and kept in memory, reports only for their owner |
| 4. Tests | Open | Unit, failure, end-to-end and lab tests. Four fuzz tests cover the files and logs that it reads. Go measures statements, not branches, so the goal of 85 % of branches is not proven. Statements: 87 % in all, `agent` 85 %, `check` 90 %, `siem` 86 %, `scope` 89 %, `drill` 88 %, `cli` 83 % |
| 5. Failure | Passed | Killed agent, lost connection, full disk, half-written input, SIEM that refuses, does not answer or answers only in part, agent that hangs |
| 6. Build | Passed | One dependency, locked. `build.sh` gives the same bytes twice |
| 7. CI | Passed | Green on `main`: tests on x86-64 and ARM64, the lab with Elastic and Wazuh on x86-64 |
| 8. Supply chain | Open | Actions pinned, `govulncheck` in CI, SBOM and checksums from `build.sh`. CodeQL runs on each pull request and on `main`: one finding, which is [accepted with a reason](DECISIONS.md). Version 0.1.0 was built while the repository was private, so it has no provenance. The release workflow adds it since 0.2.0 |
| 9. Operation | Open | JSON report, `doctor`, cleanup after a crash. There is no service to run. An upgrade was not tested |
| 10. Performance | Passed | On a cloud machine with 4 cores: 9 ms for each attempt with cleanup. Searching 100 MB of audit log takes 0.12 s and 2 MB of memory (`go test ./internal/agent -run '^$' -bench .`). The wait for the alert decides the length of a run |
| 11. Release | Passed | [0.1.0](https://github.com/Mrutyunjaya98Gouda/provefire/releases/tag/v0.1.0), a pre-release. The published files match their checksums, and the install steps of the README were followed in a clean Debian 12 container (x86-64). The ARM64 file was not started |
| 12. Documentation | Passed | Quick start followed from a clean clone, configuration, diagram, limits, troubleshooting |

## Blind spots

Tested in the lab with Linux audit, Auditbeat with Elastic 9.2.3, and a real Wazuh 4.14.1 agent: 34 situations, 34 expected answers. The lab in CI runs on a machine with systemd. A separate review by another Claude session found 15 faults, 12 of which could show a machine as "watching" that is not. All are fixed and have a test. The tests failed on the old code, except two that need functions it did not have (systemd gives no answer, an answer for another attempt). Not tested: the other sensors that are known by name, and control groups of version 1.

## The interface

Used from the setup to the result with the real Elastic 9.2.3 and Wazuh 4.14.1 of the lab on 24 December 2026, by a script that clicks through Chromium, and over a real SSH connection. The review repeated the way from the setup to the result with both systems, on the machine itself and with the harmless placeholder: all six answers were right. The pages of the demo have no finding of axe-core 4 for WCAG 2.2 AA, at 1280 and 360 pixels width. An automatic check finds only a part of the problems. Not done: a trial with people, the automatic start of a browser that is installed as a snap (such as Firefox on Ubuntu), which may not read hidden folders, a screen reader, other browsers than Chromium, and a check from a Windows or macOS computer against a real alarm system. The programs for Windows and macOS are not signed, so these systems warn before the first start.
