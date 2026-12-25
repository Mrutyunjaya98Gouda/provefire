# ProveFire

ProveFire checks whether your security alerts really go off. It runs a harmless simulated attack on a machine that you may test, waits for the alert, and if none comes, names the step where it was lost.

> **Beta.** It tests Linux and Windows machines with Elastic Security, Wazuh or Splunk Enterprise. **The part for Microsoft Sentinel was built from Microsoft's documents and never tried with the real service.** It has **no simulated attacks of its own**: it turns tests from [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) into drills, and knows 58 that need no administrator. All of them ran on the project's test machines, not in a company. There has been no independent security review. Open gates: [Readiness](docs/READINESS.md).

```
missed        this-machine placeholder-marker/plain, rule pf-ok
              broken at "parsed": the rule needs process.args, which the event does not have
```

```mermaid
flowchart LR
  S[Scope: written permission] --> P
  D[Drill: reviewed commands] --> P[provefire run]
  P <-->|local, SSH or Docker| A[Agent on the tested machine]
  A -->|harmless command with a token| L[Sensor and log]
  L --> E[Elastic, Wazuh, Splunk, Sentinel or JSON lines]
  E -->|events, rules, alerts| P
  P --> R[Report with the broken step]
```

## In the browser

```sh
provefire ui
```

This opens ProveFire in your browser, for people who do not use a command line. A helper connects the alarm system, adds the machines and records the permission. Then you read and approve each test, start a check with one button, and read in plain words which alarms work, where the others got lost, and what to ask your IT team. The pages come from your own computer, and only the browser tab that ProveFire opened can use them. It uses the same files as the command line, and the same rules: no permission or no approval, no test. The person in front of the browser can use Windows, macOS or Linux. The tested machines run Linux or Windows.

| Page | What it is for |
|---|---|
| Results | Which alarms went off, and for each other one the broken step and what to do |
| Blind spots | What the security software of each machine does not see |
| History | Since when each alarm works or is broken |
| Daily check | A check every day by itself, with a message only when something breaks or works again |
| Coverage | Which techniques of [MITRE ATT&CK](https://attack.mitre.org) your tests touch, and which have no test |
| Tests | Read, approve and take back tests, and get more in groups |

A [demo with made-up results](https://mrutyunjaya98gouda.github.io/provefire/) shows all of them.

## How it finds the broken step

Each attempt runs in a folder whose name is a random token. The command itself is not changed, and the token still ends up in the event and in the alert. ProveFire follows it:

| Step | Question |
|---|---|
| ran | Did the command work, or was it blocked? |
| recorded | Is it in the machine's own log? |
| shipped | Did it reach the SIEM? |
| on-time | Is its time right, and did it arrive before the rule looked? |
| parsed | Does it have the fields that the rule reads? |
| rule-ready | Does the rule exist, is it on, and does it run without errors? |
| matched | Would the rule fire for this event? The SIEM itself is asked |
| alerted | Is there an alert of this rule? |
| delivered | Did the alert reach the place where people see it? |

A step that could not be checked is shown as unknown. If the SIEM does not answer, the result is "inconclusive" and never a pass. Look-alikes, harmless commands that resemble the attack, must stay quiet.

## Suggested changes of a rule

If a rule is off, or its query misses the event, ProveFire looks for a small change that would have caught it: switch it on, accept one more value, or read the field in which the value really is. With Elastic and Splunk it tries the changed query on the recorded test and on the look-alikes before it shows it, and says how much more the rule would have taken in the last 24 hours. With Wazuh it can only propose a rule, and says that it is not tested. With Sentinel there are no suggestions.

ProveFire never changes a rule. A person does, after reading it. A suggestion fits the test that was run, so ask whether it also fits the attack behind it.

## Every day

```sh
provefire schedule --at 07:00 suite.yaml
```

This plans a check for each day, with systemd on Linux and the Task Scheduler on Windows. You hear from it by email or Slack only if something broke, works again, or stays broken for a week. A message names the test and the machine, and never an error text, a command or a password. Permission and approvals count as in any run: when the permission ends, nothing runs, and the message says so. See [Configuration](docs/CONFIGURATION.md#the-daily-check).

## Blind spots

An alert can only come if the sensor sees something. `provefire blind-spots suite.yaml`, or "Blind spots" in the browser, does a few harmless everyday things on each machine: it starts a program, creates a file in `/tmp`, creates one in `/etc/cron.d` if the scope allows it, and opens a connection from the machine to itself. Then it looks whether each of them reaches the SIEM. It also reads which known sensors run and what the kernel records. It never stops or changes a sensor.

| Answer | Meaning |
|---|---|
| watching | Everything that was tried arrived, and nothing speaks against it: no sensor failed during the check, no records were lost |
| partly | Some kinds of activity never arrive |
| silent | None of it arrives. If the machine wrote it down, the way from there is broken |
| stopped | A sensor does not run, is paused, or gets no records |
| unknown | Something could not be found out. This is never called good |

An event about the program behind an activity does not count as the activity: each kind leaves a trace that only its own event can carry. Name the sensors that must run with [`sensors`](docs/CONFIGURATION.md#blind-spots), because one that is gone leaves no sign of itself. Signing in, changed accounts, kernel modules, the memory of other programs, and connections to other machines are never tried, and the report says so.

## Evidence

[`lab/faults.py`](lab/faults.py) breaks a real pipeline on purpose, one fault at a time, with two attempts for each situation. Results of 24 December 2026, on one Linux machine:

| System | Situations | Attempts | Right | Narrowed down | Wrong |
|---|---|---|---|---|---|
| Elastic Security 9.2.3 with Auditbeat | 19 | 38 | 38 | 0 | 0 |
| Wazuh 4.14.1 | 9 | 18 | 16 | 2 | 0 |
| Splunk Enterprise 10.9 | 21 | 42 | 42 | 0 | 0 |

"Narrowed down" means that the broken step was listed as unchecked, but not named as the cause. It happens with Wazuh when it keeps no copy of all events. The situations include one where nothing is broken, and ones where the right answer is "inconclusive". The author of the program also chose the faults, so this shows that it works as designed, not how it does in your network. All answers: [`results-elastic.json`](lab/results-elastic.json), [`results-wazuh.json`](lab/results-wazuh.json), [`results-splunk.json`](lab/results-splunk.json). Splunk ran on one machine with its trial licence. Its tests are not repeated in public, because each run accepts Splunk's terms in somebody's name. An earlier run had 6 wrong answers: with many older alerts, looking through them took longer than the wait. That is fixed and has a test. A separate reviewer, also a Claude session, chose 3 of the situations with Splunk. In one of them the version before the review gave a wrong answer: another program set the alert off before the event of the test arrived, and ProveFire took it for its own.

**Windows.** [`lab/windows.py`](lab/windows.py) builds the way on a throw-away Windows Server 2025 of GitHub: the Sysmon that is part of Windows, Winlogbeat and Elastic. All 11 answers were right ([results](lab/results-windows.json)): nothing broken, a rule that is off or wrong, a stopped Winlogbeat, a Sysmon that leaves things out. Two of the earlier runs did not see ProveFire's own network connection. Measured on six more machines, Sysmon did not name the program for 3 of 120 connections if it ended at once and was deleted, and named it for all 120 if it stayed for three seconds. It stays now. A real program that is this quick can escape a rule that looks for its name.

**Suggested changes.** [`lab/fixes.py`](lab/fixes.py) breaks a rule, makes exactly the proposed change and runs the test again. The alert then came for all 12 changes with Elastic, 2 with Wazuh and 14 with Splunk ([Elastic](lab/results-fixes-elastic.json), [Wazuh](lab/results-fixes-wazuh.json), [Splunk](lab/results-fixes-splunk.json)).

**Blind spots.** [`lab/blindspots.py`](lab/blindspots.py) silences the sensors of the lab in different ways: paused, ended, no rules, single kinds left out, a shipper that runs and cannot reach the SIEM, a kernel that records nothing, a sensor that ends during the check, one that only reports removals, a Wazuh agent that reads the wrong file. In that last case Wazuh itself lists the agent as active. All 25 situations with Elastic, all 9 with Wazuh and all 8 with Splunk got the expected answer ([Elastic](lab/results-blindspots-elastic.json), [Wazuh](lab/results-blindspots-wazuh.json), [Splunk](lab/results-blindspots-splunk.json)). A separate reviewer chose 4 of the situations, the author of the check the others, both Claude sessions. Of the sensors that ProveFire knows by name, only Linux audit, Auditbeat, the Wazuh agent, Sysmon and Winlogbeat were tested.

**Real tests.** 58 tests from Atomic Red Team ran, each approved by its exact wording: 29 for Linux on one cloud machine as the user `nobody` ([results](lab/results-atomic.json), [script](lab/atomic.py)), and 29 for Windows on GitHub's machines ([results](lab/results-windows-packs.json)). On Linux all 29 raised the alert in Elastic and in Wazuh. That was not so at first: in the first run of 12, three alerts were missing, and ProveFire's report led to the reasons, a program that was not installed and a lab rule that expected the wrong one. On Windows all 29 raised it in Elastic. In an earlier run, two of them were stopped, because ProveFire's limit was 30 seconds and the first start of PowerShell took longer. The limit is now two minutes. The rules were written for this lab. Those for Windows and Wazuh notice every recorded command. So this shows that the tests work and can be traced, not how good any vendor's rules are.

**The interface.** It was used from the setup to the result with the real Elastic and the real Wazuh of the lab, with the same 12 tests. A program that one lab rule expects was missing on that machine. ProveFire showed one alarm that did not go off with Elastic, and one test without a clear answer with both, each with its reason. No person outside the project has tried it yet.

`lab/ssh.sh` runs a target over SSH and breaks the connection in the middle. The command stops and nothing is left.

## Install

Linux, or a Mac with an Apple chip:

```sh
curl -fsSL https://github.com/Mrutyunjaya98Gouda/provefire/releases/download/v0.4.0/install.sh | sh
```

Windows, in PowerShell. A computer that is to be tested needs it as administrator:

```powershell
irm https://github.com/Mrutyunjaya98Gouda/provefire/releases/download/v0.4.0/install.ps1 | iex
```

Then `provefire ui`. The installer compares the download with the checksums of the release. On Debian, Ubuntu, Fedora and their relatives it installs a normal package, which `apt remove provefire` or `dnf remove provefire` takes away again. You can also download the `.deb`, `.rpm` or single file from the [release](https://github.com/Mrutyunjaya98Gouda/provefire/releases) and check it yourself. An update is the same command with the new version. The packages and the programs for Windows and macOS are not signed, so these two systems can warn before the first start.

Each file has a provenance record: it was built by this repository's workflow, from this source. To check it, with the [GitHub CLI](https://cli.github.com):

```sh
gh attestation verify provefire-0.4.0-linux-amd64.deb --repo Mrutyunjaya98Gouda/provefire
```

## Try it

You need Go, and for the lab also Docker, auditd and root. The lab replaces the audit rules of the machine, so use one that you can throw away.

```sh
go build -o provefire ./cmd/provefire
sudo lab/up.sh
sudo python3 lab/faults.py elastic
sudo python3 lab/faults.py wazuh
sudo lab/down.sh
```

[`lab/splunk.sh`](lab/splunk.sh) starts Splunk instead, if you accept its terms.

For your own system, write a [scope and a suite](docs/CONFIGURATION.md), then:

```sh
provefire doctor suite.yaml    # checks permission, machines, SIEM and rules, runs no drill
provefire plan suite.yaml      # shows everything that would happen, runs nothing
provefire run -o json=today.json -o html=today.html suite.yaml
provefire diff yesterday.json today.json
provefire blind-spots -json=sight.json suite.yaml
provefire tests                # the known groups of tests
```

To use tests from your own copy of Atomic Red Team, see [Configuration](docs/CONFIGURATION.md#tests-from-atomic-red-team).

Exit codes: 0 as expected, 1 missed alerts, false alarms or blind spots, 2 wrong use, 3 without an answer, 4 a cleanup failed.

## What it does not do

- It has no attacks of its own. From Atomic Red Team it only takes tests for Linux and Windows that need no root or administrator, no preparation and no cleanup.
- It cannot test a Mac, which can only start the checks.
- It was never tried with a real Microsoft Sentinel, Splunk Cloud, Splunk Enterprise Security, or with Windows 11, a Windows domain, or a sensor for Windows other than Sysmon.
- On Windows, a test that runs as administrator can start a program that outlives it, by asking a service to start it. The agent finds only programs that the test itself started.
- The daily check runs on one computer. If that is off or broken, no message comes.
- The coverage page shows where tests exist and what they found. A technique with a green mark had one working test, and no page can show that an attack in general would be noticed.
- It does not read OpenSearch. Falco and others work only as a file of JSON lines, and that was tested with a made-up file.
- It cannot trace rules that count or combine events (threshold, EQL sequences, ES|QL). It says so instead of guessing.
- It tests machines one after the other.
- "Blind spots" tries four kinds of activity, not all that exist, once, and as one account. Many audit rules cover only some accounts, folders or login sessions, so "watching" does not mean that the same activity of a service or of another person is seen. It does not find a sensor that was changed to lie, or an attacker who controls the machine. Such a person could also change the answers of ProveFire there.
- It cannot stop a drill that you wrote and approved yourself from doing harm. See [SECURITY.md](SECURITY.md).

[Plan](docs/PLAN.md) · [Next version](docs/PLAN-0.5.md) · [Comparison](docs/COMPARISON.md) · [Decisions](docs/DECISIONS.md) · [Readiness](docs/READINESS.md) · Apache License 2.0
