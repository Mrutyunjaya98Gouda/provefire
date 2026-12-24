# ProveFire

ProveFire checks whether your security alerts really go off. It runs a harmless simulated attack on a machine that you may test, waits for the alert, and if none comes, names the step where it was lost.

> **Beta.** It tests Linux machines with Elastic Security or Wazuh. **Windows, Splunk and Microsoft Sentinel are not supported yet**, and it has **no simulated attacks of its own**. It turns tests from [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) into drills. So far 12 of them were run, and all 12 only read information. There has been no independent security review. Open gates: [Readiness](docs/READINESS.md).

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
  L --> E[Elastic, Wazuh or JSON lines]
  E -->|events, rules, alerts| P
  P --> R[Report with the broken step]
```

## In the browser

```sh
provefire ui
```

This opens ProveFire in your browser, for people who do not use a command line. A helper connects Elastic or Wazuh, adds the machines and records the permission. Then you read and approve each test, start a check with one button, and read in plain words which alarms work, where the others got lost, and what to ask your IT team. The pages come from your own computer, and only the browser tab that ProveFire opened can use them. It uses the same files as the command line, and the same rules: no permission or no approval, no test. The person in front of the browser can use Windows, macOS or Linux. The tested machines run Linux.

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

"Narrowed down" means that the broken step was listed as unchecked, but not named as the cause. It happens with Wazuh when it keeps no copy of all events. The situations include one where nothing is broken, and ones where the right answer is "inconclusive". The author of the program also chose the faults, so this shows that it works as designed, not how it does in your network. All answers: [`results-elastic.json`](lab/results-elastic.json), [`results-wazuh.json`](lab/results-wazuh.json).

**Blind spots.** [`lab/blindspots.py`](lab/blindspots.py) silences the sensors of the lab in different ways: paused, ended, no rules, single kinds left out, a shipper that runs and cannot reach the SIEM, a kernel that records nothing, a sensor that ends during the check, one that only reports removals, a Wazuh agent that reads the wrong file. In that last case Wazuh itself lists the agent as active. All 25 situations with Elastic and all 9 with Wazuh got the expected answer ([Elastic](lab/results-blindspots-elastic.json), [Wazuh](lab/results-blindspots-wazuh.json)). The author of the check chose 30 of the situations and a separate reviewer 4, both Claude sessions. Of the sensors that ProveFire knows by name, only Linux audit, Auditbeat and the Wazuh agent were tested.

**Real tests.** 12 tests from Atomic Red Team ran on one cloud machine as the user `nobody` ([results](lab/results-atomic.json), [script](lab/atomic.py)). In the first run Elastic raised 9 of 12 alerts. ProveFire's report led to the reasons for the other three: a program that two tests need was not installed, and one lab rule expected `ss` where the test fell back to `lsof`. After installing the program and correcting the rule, 12 of 12 alerts came. The Elastic rules were written for this lab, and the Wazuh rule reports every recorded command, so this does not say how good any vendor's rules are.

**The interface.** It was used from the setup to the result with the real Elastic and the real Wazuh of the lab, with the same 12 tests. A program that one lab rule expects was missing on that machine. ProveFire showed one alarm that did not go off with Elastic, and one test without a clear answer with both, each with its reason. No person outside the project has tried it yet.

`lab/ssh.sh` runs a target over SSH and breaks the connection in the middle. The command stops and nothing is left.

## Install

For Linux on x86-64 (use `arm64` in the name for ARM):

```sh
base=https://github.com/Mrutyunjaya98Gouda/provefire/releases/download/v0.3.0
curl -fLO "$base/provefire-0.3.0-linux-amd64" -O "$base/SHA256SUMS"
sha256sum -c --ignore-missing SHA256SUMS
sudo install -m 755 provefire-0.3.0-linux-amd64 /usr/local/bin/provefire
provefire version
```

The person in front of the browser can also use the file for Windows (`provefire-0.3.0-windows-amd64.exe`) or for a Mac with an Apple chip (`provefire-0.3.0-darwin-arm64`). These two are not signed, so the system warns before the first start.

Each file has a provenance record: it was built by this repository's workflow, from this source. To check it, with the [GitHub CLI](https://cli.github.com):

```sh
gh attestation verify provefire-0.3.0-linux-amd64 --repo Mrutyunjaya98Gouda/provefire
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

For your own system, write a [scope and a suite](docs/CONFIGURATION.md), then:

```sh
provefire doctor suite.yaml    # checks permission, machines, SIEM and rules, runs no drill
provefire plan suite.yaml      # shows everything that would happen, runs nothing
provefire run -o json=today.json -o html=today.html suite.yaml
provefire diff yesterday.json today.json
provefire blind-spots -json=sight.json suite.yaml
```

To use tests from your own copy of Atomic Red Team, see [Configuration](docs/CONFIGURATION.md#tests-from-atomic-red-team).

Exit codes: 0 as expected, 1 missed alerts, false alarms or blind spots, 2 wrong use, 3 without an answer, 4 a cleanup failed.

## What it does not do

- It has no attacks of its own. From Atomic Red Team it only takes Linux tests that need no root, no preparation and no cleanup.
- It tests Linux machines only. Windows and macOS can only start the checks.
- It does not read Splunk, Microsoft Sentinel or OpenSearch. Falco and others work only as a file of JSON lines, and that was tested with a made-up file.
- It cannot trace rules that count or combine events (threshold, EQL sequences, ES|QL). It says so instead of guessing.
- It tests machines one after the other.
- "Blind spots" tries four kinds of activity, not all that exist, once, and as one account. Many audit rules cover only some accounts, folders or login sessions, so "watching" does not mean that the same activity of a service or of another person is seen. It does not find a sensor that was changed to lie, or an attacker who controls the machine. Such a person could also change the answers of ProveFire there.
- It cannot stop a drill that you wrote and approved yourself from doing harm. See [SECURITY.md](SECURITY.md).

[Plan](docs/PLAN.md) · [Comparison](docs/COMPARISON.md) · [Decisions](docs/DECISIONS.md) · [Readiness](docs/READINESS.md) · Apache License 2.0
