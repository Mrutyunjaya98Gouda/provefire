# Readiness

**Beta.** State of 24 December 2026. A second Claude session, which had not built it, attacked version 0.1.0 and found and fixed 21 faults. There has been no independent security review by people. The interface in the browser (0.2.0) had its own separate review by another Claude session: 14 faults, all fixed. So did the blind spot finder (0.3.0): 15 faults, all fixed. Each has a test that failed before the fix, except one about the names of results.

The additions of 0.4.0 (Windows machines, Splunk, Sentinel, suggested changes, the daily check, history, coverage, more tests, the installers) had a separate review too, by a Claude session that had not built them: 18 faults, all fixed. The worst one was tried with a real Splunk: another program set an alert off, the event of the test arrived only after it, and ProveFire said that the alarm works.

| Gate | State | Evidence, or what is missing |
|---|---|---|
| 1. Function | Passed | Every feature in the README was run: [`lab/`](../lab), 58 tests from Atomic Red Team ([Linux](../lab/results-atomic.json), [Windows](../lab/results-windows-packs.json)). **Except Microsoft Sentinel**, which only met a stand-in. What does not exist is listed under "What it does not do" |
| 2. Security | Passed, without a review by people | [Threat model](../SECURITY.md), one test for each promise. Nearly all faults of the two reviews have a test that failed before the fix |
| 3. Safe defaults | Passed | Opens no port except on this computer for `provefire ui`, needs a scope, secrets only from the environment or typed into the interface and kept in memory. The daily check keeps them in a file only if the person says so. Reports only for their owner |
| 4. Tests | Open | Unit, failure, end-to-end and lab tests. Five fuzz tests cover the files, logs and queries that it reads. Go measures statements, not branches, so the goal of 85 % of branches is not proven. Statements: 83 % in all, `agent` 85 %, `check` 94 %, `siem` 85 %, `scope` 89 %, `drill` 90 %, `ui` 85 %. Lower are `daily` 63 % and `cli` 53 %, because the timer of the system and the kept passwords on the command line are only tried in the lab and on Windows |
| 5. Failure | Passed | Killed agent, lost connection, full disk, half-written input, SIEM that refuses, does not answer or answers only in part, agent that hangs |
| 6. Build | Passed | One dependency, locked. `build.sh` gives the same bytes twice |
| 7. CI | Passed | Green on `main`: tests on x86-64 and ARM64, on Windows and macOS, the lab with Elastic and Wazuh on Linux, and with Elastic on Windows. The lab with Splunk runs only by hand, because of its terms |
| 8. Supply chain | Open | Actions pinned, `govulncheck` in CI, SBOM and checksums from `build.sh`. CodeQL runs on each pull request and on `main`: one finding, which is [accepted with a reason](DECISIONS.md). Version 0.1.0 was built while the repository was private, so it has no provenance. The release workflow adds it since 0.2.0 |
| 9. Operation | Open | JSON report, `doctor`, cleanup after a crash. The daily check is started by the system. An upgrade was tried with the Debian package only, over itself |
| 10. Performance | Passed | On a cloud machine with 4 cores: 9 ms for each attempt with cleanup. Searching 100 MB of audit log takes 0.12 s and 2 MB of memory (`go test ./internal/agent -run '^$' -bench .`). The wait for the alert decides the length of a run |
| 11. Release | Passed | [0.1.0](https://github.com/Mrutyunjaya98Gouda/provefire/releases/tag/v0.1.0), a pre-release. The published files match their checksums, and the install steps of the README were followed in a clean Debian 12 container (x86-64). The ARM64 file was not started. The next version has packages and installers, tried on Ubuntu, Debian 12, Fedora 43, Alpine 3.22 and Windows Server 2025, from a local copy of the files and not from a release |
| 12. Documentation | Passed | Quick start followed from a clean clone, configuration, diagram, limits, troubleshooting |

## Blind spots

Tested in the lab with Linux audit, Auditbeat with Elastic 9.2.3, and a real Wazuh 4.14.1 agent: 34 situations, 34 expected answers. The lab in CI runs on a machine with systemd. A separate review by another Claude session found 15 faults, 12 of which could show a machine as "watching" that is not. All are fixed and have a test. The tests failed on the old code, except two that need functions it did not have (systemd gives no answer, an answer for another attempt). Not tested: the other sensors that are known by name, and control groups of version 1.

## Windows

Tested on Windows Server 2025 of GitHub, with its own Sysmon, Winlogbeat and Elastic 9.2.3, as administrator. Not tested: Windows 10 and 11, a normal account without administrator rights, a domain, the way over SSH, other sensors than Sysmon, Splunk or Wazuh with Windows machines. Two early lab runs did not see ProveFire's own network connection. The likely reason is that its program ended before Sysmon looked up the name, so it now stays for three seconds. That fits the measurements in the README, but the two old runs cannot be examined any more.

## Splunk and Sentinel

Splunk Enterprise 10.9 in a container, with its trial licence, as administrator: 21 situations, 3 of them from the separate review, 14 suggested changes, 8 situations of blind spots. Not tested: Splunk Cloud, Enterprise Security (the index `notable`), a cluster, an account with few rights, large amounts of data. Sentinel was built from Microsoft's documents of December 2026. **Nobody has tried it with the real service.**

## The daily check

The lab in CI plans a real check with systemd and receives the message with a stand-in for a mail server. Slack met a stand-in for its server. On Windows the real Task Scheduler took the plan, but no planned run was waited for.

## The interface

Used from the setup to the result with the real Elastic 9.2.3 and Wazuh 4.14.1 of the lab on 24 December 2026, by a script that clicks through Chromium, and over a real SSH connection. The review repeated the way from the setup to the result with both systems, on the machine itself and with the harmless placeholder: all six answers were right. The pages of the demo have no finding of axe-core 4 for WCAG 2.2 AA, at 1280 and 360 pixels width. An automatic check finds only a part of the problems. Not done: a trial with people, the automatic start of a browser that is installed as a snap (such as Firefox on Ubuntu), which may not read hidden folders, a screen reader, other browsers than Chromium, and a check from a Windows or macOS computer against a real alarm system. The programs for Windows and macOS are not signed, so these systems warn before the first start.
