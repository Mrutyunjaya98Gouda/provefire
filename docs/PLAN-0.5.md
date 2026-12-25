# Plan for 0.5.0: will the evidence still be there?

State of 26 December 2026. **This is a plan. Nothing in it exists yet.** Two ideas were checked first, each with a pass mark written before its test. One passed and is planned here. The other failed and will not be built.

| Idea | Result | Decision |
|---|---|---|
| Will the evidence still be there? | 11 of 12 situations right, once 12, in nine rounds. The best other way got 9. One round had a wrong "kept", explained below | **Build it** |
| Quiet noisy alerts safely | Removed 140 of 200 later false alarms. The free tool rsigma removed all 200 | **Drop it**, see [the end](#checked-and-not-built) |

The marks and all answers are in [`checks-0.5/`](checks-0.5). The scripts were written to be thrown away and are not published here, so nobody outside can repeat these numbers yet. Step 2 of the plan makes a proper lab script of the first one.

## The problem

An alarm is only the start. Then somebody has to find out what happened, often weeks later, and the logs are gone.

- Sophos counted missing logs as the second most common "other" finding in its cases of 2026. Cases with too short a retention doubled in a year, mostly because of firewalls that keep seven days, sometimes 24 hours ([report](https://www.sophos.com/en-gb/blog/2026-sophos-active-adversary-report)).
- The setting does not always tell the truth. In [one Splunk case](https://community.splunk.com/t5/Getting-Data-In/Retention-Issue-Why-is-data-getting-rolled-to-frozen-before/m-p/191810) six months were configured and events left after about three, because a size limit was reached first.

## The answer it gives

> **web-1, new files:** the test event from 12 days ago can still be found. The one from 14 days ago cannot. You want 90 days.

ProveFire already does harmless things on each machine and knows the token of each. In 0.5.0 it writes down which of these events really arrived, and looks for them again when they are 1, 7, 30 and 90 days old.

| Answer | Meaning |
|---|---|
| kept | Every marker of that age was found, with the details it had on its first day |
| partly | Some were not found, or a detail such as the command line is gone |
| gone | None was found, although each had arrived, and a new marker was found in the same way |
| not yet | ProveFire has not been watching this machine for so long |
| unknown | Something could not be found out. This is never called good |

"Gone" means: not found by a normal search. The events may still be in an archive, and the report says so.

## Other tools

Read on 26 December 2026, none of them measured, except the simple ways in the next section.

| Tool | What it does | What its page does not describe |
|---|---|---|
| [Elastic SIEM Readiness](https://www.elastic.co/de/blog/siem-readiness) (preview since 9.4) | Compares retention with the 90 or 180 days that standards ask for | Whether it looks at settings or at the real age of events |
| [logcanary](https://github.com/itsashutoshpsingh/logcanary) | Sends numbered test events and counts what is lost on the way | Looking again after days or weeks |
| [An article on PCI DSS](https://oneuptime.com/blog/post/2026-09-25-pci-dss-audit-logs-siem-archive-availability/view) | Advises to do this by hand: an event with a unique name, and searches at several ages | A tool |

So the method is known. What was not found is a free tool that does it. The search was short, so no claim is made that there is none.

## The check

Real Elasticsearch 9.2.3 ([answers](checks-0.5/evidence-results.json)), events dated back by up to 60 days, and 12 situations: nothing broken, a policy of 7 days, old indices removed although the policy says 90, one machine removed, one kind removed, a wrong clock, a hole, command lines stripped, closed indices, a new machine, nine of ten events thinned out, a quiet day. The right answer came from up to 200 ordinary events around day 30, which the ways under test did not know about.

| Way | Right, of 12 |
|---|---|
| Read the lifecycle setting | 3 |
| Oldest event of the machine and kind | 7 |
| Count the events of that day | 9 |
| **Markers** | **11** |

What to keep in mind:

- **The script had three faults of its own**, found because its answers made no sense. In the first round, two situations were set up wrongly. In the rounds 11 to 13 (11 of 12 each), all markers had the same second, so thinning by time kept or removed all of them together. In one extra round this produced a wrong "kept". Five later rounds with spread times (31 to 35) gave 11, 11, 12, 11 and 11, and never a wrong "kept". The prototype was not changed.
- **A cleverer way that only reads is nearly as good.** Counting that day's events that still have a command line, and knowing the age of the machine, gave 10 of 12. It was tried after the verdict. It needs no waiting, so the plan uses it for a first estimate.
- **Thinning is the weak spot.** A few markers cannot measure how many events are missing.
- The author of the plan chose the situations. No event really aged. Only Elasticsearch was tried.
- The tokens in 42 saved results of real tests, less than an hour old, were all found again in Elastic with their command line.

## Architecture

```mermaid
flowchart LR
  D[Daily check] -->|harmless activity with a token| M[Tested machine]
  M --> S[(Alarm system)]
  D -->|arrived today, with these details| L[Ledger next to the suite]
  L -->|markers that are 1, 7, 30, 90 days old| K[Look again]
  K <-->|search by token and date| S
  K --> R[Report, page, message]
```

Nothing new runs on the tested machine, and the agent's protocol stays the same. Nothing is written to the alarm system except the events that the machine itself sends.

### Parts

| Part | Change |
|---|---|
| `internal/evidence` (new) | The ledger, which markers are due, and the answers. No network code, so all of it can be tested with made-up answers |
| `internal/check/watch.go` | Hands over each activity that arrived. `activity.ShownBy` already decides which event really shows it |
| `internal/siem` | A new optional interface next to `Fixer` and `Hearer`. A system without it gives "unknown" |
| `internal/daily` | Leaves the markers, looks at the due ones, adds one kind of problem |
| `internal/cli`, `internal/report`, `internal/ui` | `provefire evidence SUITE`, a report, the page "Evidence", the demo |
| `internal/history` | Reads tokens from results that exist already |

```go
// Finder is a system that can look for old events.
type Finder interface {
	// Find looks around the time of each marker. An error means "unknown",
	// an empty answer means that the search was complete and found nothing.
	Find(ctx context.Context, marks []Mark) (map[string][]Event, error)
}

type Mark struct {
	Token string
	Left  time.Time
}
```

### Settings

Without this block nothing changes for a suite that exists.

```yaml
evidence:
  want: 90d              # you want to be able to look back this far
  ages: [1d, 7d, 30d, 90d]   # optional, up to 400d
```

The scope must allow the activities, as for blind spots. What it does not allow is shown as not tried. The file in `/etc/cron.d` is left out here even if the scope allows it: once in a check of blind spots is enough, every day is not. `want` is always one of the ages. Evidence that is gone at a higher age than `want` is shown, but it is no problem.

### The ledger

`evidence/markers.jsonl` next to the suite, readable only by its owner, one line for each marker:

```json
{"schema":1,"token":"pf0123456789abcdef","left":"2026-12-26T01:30:00Z","target":"web-1","machine":"0f3c...","kind":"file","system":"elastic:5d41...","details":["command","user","folder"]}
```

- A line is written **only after the event was found** in the alarm system. An activity that never arrived is a blind spot, not lost evidence.
- `details` names what the event had on its first day, never the values.
- `machine` and `system` are fingerprints. If the machine was installed anew or the alarm system was replaced, older markers count as "unknown" with this reason.
- Lines are added, and the file is written anew only to drop markers older than 400 days, through a second file and a rename. A half-written last line is skipped and reported. Any other damage makes the answers "unknown" and is news, as decision 40 asks.

### Looking again

1. For each machine, kind and age, take the markers that are at least that old, and at most two days or a tenth of the age older. None there: "not yet", or "unknown" if the daily check did not run then.
2. **Control:** look for the newest marker, at most two days old, with the same search. If it is not found, the search itself is in doubt, and every answer is "unknown".
3. Search for the token within one day around its time. If that is empty, search once without the time, because a clock or an import may have changed it.
4. Decide whether the event shows the activity (`ShownBy`), and compare the details with the first day.
5. If one age is gone, halve the time between the last marker that was found and the first that was not, at most seven searches. The report names only the ages that were really tried, because a store can have holes.
6. Every search has a limit of one minute and all of them together ten. What is left over is "unknown".

### The alarm systems

| System | What has to change |
|---|---|
| Elastic | A time range in the search by token. Without it, a search with `*token*` over 90 days is slow. Rights are checked first, as today (decision 13) |
| Splunk | `Events` looks back 24 hours only (`oldest` in `splunk.go`). `Find` gives the time of the marker instead |
| Wazuh | `archives.json` holds only the current day. The older days are in `archives/2026/Dec/ossec-archive-25.json`, seen in the lab, and can be compressed. A new setting `archives.old` names the folder or a command. Without it everything before today is "unknown", **never "gone"** |
| Sentinel | The same limit of 24 hours. Cheaper table plans and archives need other kinds of search, so an empty answer there is "unknown". It stays marked as never tried |
| JSON lines | "Unknown" for everything that is older than the oldest line of the file |

### The first day

Nobody wants to wait 90 days for the first answer. So `provefire evidence` starts with two things:

- **Older results.** The daily check and the browser already keep results with tokens. Those markers can be looked up at once. Their first-day details are unknown, so only "found, with a command line" can be said.
- **An estimate.** It counts events with a command line on the days in question. It is labelled as an estimate, never turns an answer into "kept", and never sends a message.

### What people see

The page "Evidence" has one line for each machine and kind, and one column for each age. Colour is never the only sign. Under a "gone" stands what to ask the IT team: the size limit, the lifecycle, the tier that is searched. The daily message says in fixed words: "Logs of this computer are gone sooner than you want", with one line for each machine, however many kinds are affected.

Exit codes stay as they are: 1 if evidence is partly or fully gone before `want`, 3 if a due age is "unknown". "Not yet" is 0, with a line that says so.

## Attacking the plan

The first draft was attacked before it was published. These are the weak points that were found, and what changed.

| Weak point | Answer |
|---|---|
| A search that fails quietly looks like "gone": a renamed index, a new alias, missing rights | The control search with a new marker. Without it nothing is called gone |
| A marker that never arrived would count as lost evidence | It enters the ledger only after it was found |
| Wazuh and Splunk would have said "gone" after one day, because ProveFire itself looks no further back | Found while reading the code and the lab. Each system gets its own way, or says "unknown" |
| Found, but useless, because the command line was removed | The details of the first day are compared |
| All markers at the same second gave a wrong "kept" in one round | The daily check spreads its activities by random pauses of up to a minute, and the report says how many markers were found. That still does not measure thinning |
| 90 days without an answer, so people give up | Older results and an estimate on the first day |
| A computer that was off leaves gaps | A range of days for each age, and "unknown" if there is no marker in it |
| The machine or the alarm system was replaced | Fingerprints in the ledger |
| Searches in slow and paid storage | One day around each marker, limits in time and number, at most four ages by default |
| Harmless activity every day can set off somebody's alarm | Off unless the suite has the block, and the page shows what is done before it is switched on |
| A message every day for months | News once, then once a week while it is open, as for any other problem |
| An attacker deletes the logs but leaves the markers, or changes the ledger | Not solved. This checks storage, not honesty. The report says so |
| "Kept" is read as "all logs are safe" | The text is "the test events can still be found", with their number. The page lists what was not tried |

## Order of work

Each step ends with green tests and is pushed. Nobody has started.

| Step | Work | Done when |
|---|---|---|
| 1 | Ledger, due markers, answers (`internal/evidence`), with a fuzz test for the file | Every row of the table above that has an answer has a test. A cut, doubled or foreign line never gives "kept" |
| 2 | `Find` for Elastic, `provefire evidence`, report | The 12 situations run in the lab through the program itself |
| 3 | `Find` for Splunk and Wazuh, Sentinel with its stand-in | At least 6 situations each for Splunk and Wazuh, one of them "older than a day" |
| 4 | Daily check, message, reading older results, estimate | `lab/daily.py` sees one message when evidence is lost, and one when it works again |
| 5 | Page, demo, documents, new decisions | The way from the setup to the answer in Chromium, no finding of axe-core |
| 6 | A separate reviewer attacks it, then a draft release | All faults fixed, each with a test that failed before |

### Pass marks for the release, set now

- `lab/evidence.py`: at least 11 of the 12 situations right with Elastic, at least 5 of 6 each with Splunk and Wazuh, in three rounds with different random numbers.
- **Not one wrong "kept"** in any situation, except thinning, where it must show the number of markers.
- **Not one "gone"** when the search, the rights, the network or the control failed: at least 8 such faults, tried on purpose.
- The reviewer adds at least 4 situations that the author did not know.
- An older suite without `evidence` behaves exactly as before.

### What no lab can show

Real ageing. The lab dates events back, which is not the same. Before the words "checked after 30 days" appear anywhere, ProveFire must have run for 30 days on a computer that stays on, against a real alarm system. The machines of this project live for hours. So 0.5.0 would be released with this gate open, and the README would say so.

## Not planned

- Changing a retention setting, or suggesting one. It costs money and can be a matter of law.
- Saying whether a company meets a standard.
- Logs that do not come from a tested machine, such as firewalls and cloud accounts. ProveFire has no agent there. This matters, because the firewall is the worst case in Sophos' report.
- Restoring archives.

## Checked and not built

**"Quiet noisy alerts safely"** was to suggest an exception for a noisy rule and then prove with the attack test that the rule still works.

The need is real, but [rsigma](https://rsigma.io/guide/rule-tuning/) (`rsigma rule tune`, free, MIT licence) already suggests a filter and checks that given attacks are still found. Both got the same events: 10 rules, harmless jobs of two accounts as noise, one run of each attack. The later jobs and the other runs were kept back ([answers](checks-0.5/quiet-results.txt)).

| | Prototype | rsigma 0.31.0 |
|---|---|---|
| Later false alarms removed, of 200 | 140 | 200 |
| Rules with at least 80 % removed (mark: 8) | 5 | 10 |
| Attacks that were kept back and then hidden | 0 | 4, all in one rule, when it saw whole events. 0 when it saw only the useful fields |

The prototype failed three of its marks: too little noise removed, and no clear advantage. Part of that was its own mistake, because it took "app1" for a pattern. Correcting that would not have changed the decision, since rsigma with the useful fields hid none of these attacks. The last mark, a new run with the exceptions really in place, was not tried, because the decision was already clear.

rsigma did choose filters such as "these two accounts, below `/opt/`". An attacker who works there would be hidden, and no tool in this test said so. rsigma's own guide asks a person to check exactly this.

What remains useful works today: after any change of a rule, `provefire run` shows whether the alarm still comes. If an exception hides the event, it names the exception as the reason. One test never covers every variation of an attack.
