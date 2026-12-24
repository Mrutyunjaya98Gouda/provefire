# ProveFire

ProveFire checks whether your security alerts really go off. It runs a harmless simulated attack on a machine that you may test, waits for the alert, and if none comes, names the step where it was lost.

> **Unfinished, not released.** The program works from end to end, but it has **no simulated attacks of its own**. It can turn tests from [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) into drills, and none of those has been run yet. Everything below was tested with placeholder commands that only write a marker file. There has been no independent security review.

```
missed        this-machine placeholder-marker/plain, rule pf-ok
              broken at "parsed": the rule needs process.args, which the event does not have
```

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

## Evidence

[`lab/faults.py`](lab/faults.py) breaks a real pipeline on purpose, one fault at a time, with two attempts for each situation. Results of 23 December 2026, on one Linux machine:

| System | Situations | Attempts | Right | Narrowed down | Wrong |
|---|---|---|---|---|---|
| Elastic Security 9.2.3 with Auditbeat | 15 | 30 | 30 | 0 | 0 |
| Wazuh 4.14.1 | 8 | 16 | 14 | 2 | 0 |

"Narrowed down" means that the broken step was listed as unchecked, but not named as the cause. It happens with Wazuh when it keeps no copy of all events. The situations include one where nothing is broken, and ones where the right answer is "inconclusive". The author of the program also chose the faults, so this shows that it works as designed, not how it does in your network. All answers: [`results-elastic.json`](lab/results-elastic.json), [`results-wazuh.json`](lab/results-wazuh.json).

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
provefire doctor suite.yaml    # checks the SIEM and the rules, runs nothing
provefire plan suite.yaml      # shows every command, runs nothing
provefire run -o json=today.json -o html=today.html suite.yaml
provefire diff yesterday.json today.json
```

To use tests from your own copy of Atomic Red Team, see [Configuration](docs/CONFIGURATION.md#tests-from-atomic-red-team).

Exit codes: 0 as expected, 1 missed alerts or false alarms, 2 wrong use, 3 without an answer, 4 a cleanup failed.

## What it does not do

- It has no attacks of its own. From Atomic Red Team it only takes Linux tests that need no root, no preparation and no cleanup.
- It tests Linux machines only.
- It does not read Splunk, Microsoft Sentinel or OpenSearch. Falco and others work only as a file of JSON lines, and that was tested with a made-up file.
- It cannot trace rules that count or combine events (threshold, EQL sequences, ES|QL). It says so instead of guessing.
- It tests machines one after the other.
- It cannot stop a drill that you wrote and approved yourself from doing harm. See [SECURITY.md](SECURITY.md).

[Plan](docs/PLAN.md) · [Comparison](docs/COMPARISON.md) · [Decisions](docs/DECISIONS.md) · [Readiness](docs/READINESS.md) · Apache License 2.0
