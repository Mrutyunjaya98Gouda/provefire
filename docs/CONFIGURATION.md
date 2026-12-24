# Configuration

`provefire ui` writes these files for you, and keeps what it does not know. This page is for the command line and for settings that the interface does not show.

Two files and the drills, all YAML. Unknown names are errors, so a typing mistake cannot switch off a check. Working examples are in [`lab/`](../lab). Relative paths start at the folder of the suite.

## Scope: the permission

```yaml
schema: 1
owner: Example Ltd
approved_by: Head of IT
approved: 2026-12-23
expires: 2027-03-31        # at most a year, the last day counts
hosts:
  - hostname: web-1        # as the machine reports it, no patterns
    machine_id: 0f3c...    # optional, content of /etc/machine-id
risk: [read-only, workspace]   # and system-file
allow_root: false
drills:                    # drills that are not part of ProveFire
  - {id: my-drill, sha256: ...}   # from "provefire lint"
```

## Suite: what to test

```yaml
schema: 1
scope: scope.yaml
drills: [my-drills]
targets:
  - name: this-machine
    host_log: /var/log/audit/audit.log
  - name: web-1
    agent: [ssh, -oBatchMode=yes, web-1, sudo, provefire, agent, --host-log, /var/log/audit/audit.log]
siem:                      # exactly one
  elastic:
    elasticsearch: https://es.example:9200
    kibana: https://kibana.example
    space: default
    events_index: logs-*,auditbeat-*
    token_fields: [process.working_directory]   # optional
    api_key_env: ELASTIC_API_KEY                # or user and password_env
    tls: {ca_file: ca.pem}                      # or pin_sha256
wait: 5m                   # longer than the interval of the slowest rule
checks:
  - {drill: my-drill, rule: my-rule-id, targets: [web-1]}
delivery: {file: /var/log/ticket-system.jsonl}  # optional: the alert must also arrive here within "wait"
known_gaps:                # accepted misses, until a day. A false alarm needs the name of its look-alike
  - {drill: my-drill, variant: plain, reason: rule in work, until: 2027-01-31}
```

The program must be installed on each tested machine, in the same version. `agent` can be any command that starts it, for example `docker exec -i NAME provefire agent`. SSH and Docker were tested, kubectl was not.

### Windows machines

```yaml
targets:
  - name: PC-7
    system: windows        # linux if missing
    agent: [ssh, -oBatchMode=yes, PC-7, provefire, agent, --allow-custom, --host-log, Microsoft-Windows-Sysmon/Operational]
```

A drill runs only on machines of its own system. `host_log` is the name of a part of the event log. The sensor must record the folder in which a program starts, because the token is in its name. Sysmon does (field `CurrentDirectory`). The event 4688 of Windows itself does not, so it cannot be traced. Windows Server 2025 has Sysmon as an optional feature. To reach the machine by SSH, install the OpenSSH server of Windows. The way over SSH to Windows was not tested, only the agent on the machine itself.

### Blind spots

```yaml
targets:
  - name: web-1
    agent: [ssh, web-1, sudo, provefire, agent, --host-log, /var/log/audit/audit.log]
    sensors: [auditd, auditbeat]   # must run on this machine
known_gaps:                        # an accepted blind spot
  - {drill: watch-file, reason: busy build server, until: 2027-01-31}
```

`provefire blind-spots [-json FILE] SUITE` needs no `checks`. The four kinds are `watch-program` and `watch-network` (risk `read-only`), `watch-file` (`workspace`), and `watch-system-file` (`system-file` and `allow_root: true`, and the agent must be root). They are part of ProveFire, so they need no pin, but the scope must allow their risk. What it does not allow is shown as not tried.

- `sensors` takes known names (`auditd`, `auditbeat`, `filebeat`, `elastic-agent`, `elastic-endpoint`, `wazuh-agent`, `falco`, `osqueryd`, `sysmon`, `tetragon`, `falcon-sensor`, `mdatp`), or the name of any other program. The setup in the browser writes down what runs when you add a machine. Without `sensors`, one that is enabled in systemd and does not run is still noticed.
- The machine's own log (`host_log`) tells "not recorded" from "recorded, but not sent". Without it, a missing network connection is unknown, because many sensors leave out connections inside a machine on purpose.
- Wazuh needs `archives`. Without them nobody can see whether an event arrived, and the answer is unknown.
- Only root can ask the kernel for its audit rules and lost records. If the agent may not see the programs of others (`hidepid`), the answer is never "watching".
- If something is missing, it waits for the full `wait`. A `wait` that is shorter than the usual delay of your SIEM gives wrong blind spots.
- An accepted gap changes only the exit code, never the answer.

**Wazuh**

```yaml
  wazuh:
    api: https://wazuh.example:55000
    user: provefire
    password_env: WAZUH_PASSWORD
    tls: {pin_sha256: ...}
    alerts: {command: [ssh, wazuh, cat, /var/ossec/logs/alerts/alerts.json]}   # or file
    archives: {file: /var/ossec/logs/archives/archives.json}  # optional, needs logall_json
```

**Splunk**

```yaml
  splunk:
    url: https://splunk.example:8089     # the management port, not the web page
    events_index: main,linux
    alerts_index: notable                # optional, only with Enterprise Security (never tried)
    app: search                          # where searches run that belong to no rule
    token_env: SPLUNK_TOKEN              # or user and password_env
    tls: {pin_sha256: ...}               # or ca_file
```

A rule is the name of a saved search. It needs the action "Add to Triggered Alerts", or nobody can see from outside whether it went off. If the search itself names a time, such as `earliest=-5m`, or the alert has a condition of its own, ProveFire cannot repeat it later and says "unknown" where it would have to guess. ProveFire runs the searches of your rules again, on the events of the test. It refuses every command that is not on its [list of commands that only read](../internal/siem/splunk.go), and every search inside another one.

**Microsoft Sentinel** (built from documents, never tried with the real service)

```yaml
  sentinel:
    tenant: 00000000-0000-0000-0000-000000000000
    client: 00000000-0000-0000-0000-000000000000   # an application in Microsoft Entra ID
    secret_env: SENTINEL_SECRET
    subscription: 00000000-0000-0000-0000-000000000000
    resource_group: security
    workspace: my-workspace
    workspace_id: 00000000-0000-0000-0000-000000000000
    tables: [Event, Syslog, DeviceProcessEvents]
```

A rule is the id or the name of an analytics rule. Only scheduled and near-real-time rules in KQL can be traced. The addresses are those of Microsoft's public cloud.

**Any program that writes JSON lines**

```yaml
  files:
    alerts: {file: /var/log/falco.json}
    events: {file: ...}    # optional
    rule_field: rule
    time_field: time
```

### Rights

Give ProveFire its own account. For Elastic it reads events, alerts and rules, and runs rule previews. A preview writes to Elastic's separate preview index. These rights were tested with Elastic 9.2.3 in the space `default` ([`lab/faults.py`](../lab/faults.py), function `account`):

| Right | What for |
|---|---|
| Index privilege `read` on your events index | Did the event arrive? |
| `read` on `.alerts-security.alerts-default` | Is there an alert? |
| Kibana: Security, `Read` | Is the rule there and switched on? |
| `read` on `*preview.alerts-security.alerts-default*`, and Kibana: Security, `All` | Would the rule match? Kibana asks for `All` before it runs a preview. That right can also change rules |

Without the last row ProveFire still finds alerts and most faults, and shows the steps "parsed" and "matched" as unknown.

For Wazuh the account needs to read rules and the manager's configuration, and to use the rule test. The smallest role was not tested: the lab uses the account `wazuh` of the test image.

For Splunk, the account needs to search the indexes above (`srchIndexesAllowed`), and to read saved searches, triggered alerts and the jobs behind them. The lab uses an administrator, so the smallest role was not tested. For Sentinel, Microsoft's documents name the roles "Microsoft Sentinel Reader" and "Log Analytics Reader". Nobody tried them here.

## The daily check

```yaml
notify:                                # in the suite
  email:
    server: smtp.example.com:587       # always encrypted
    from: provefire@example.com
    to: [it@example.com]
    user: provefire                    # optional, with password_env
    password_env: MAIL_PASSWORD
  slack: {webhook_env: SLACK_WEBHOOK}  # the address of a webhook is a secret too
```

```sh
provefire daily --message suite.yaml       # sends a trial message
provefire schedule --keep-secrets --at 07:00 suite.yaml
provefire schedule suite.yaml              # shows the plan
provefire schedule --off suite.yaml
```

- A check without a person needs the passwords. `--keep-secrets` copies them from the environment into `secrets.json` next to the suite, which only your account can read. It is not encrypted, because a key next to it would add nothing. `--off` leaves it there: delete it if you do not need it.
- It runs under your account. On Linux without a session, for example on a server, allow it once with `loginctl enable-linger`. On Windows it runs only while you are signed in, also if the screen is locked.
- One account has one daily check. To plan another suite, end the first with `--off` and its file.
- As root, everything that the suite names must belong to root, and so must the folders.
- A computer that was off runs the check when it is on again.
- You get a message when a problem is new, when it is solved, once a week while it is open, and in the week before the permission ends. The word "unclear" is a problem too: nobody knows then whether the alarm works.
- Slack was tested with a stand-in for its server, email with a real mail protocol but no real provider.

## Drill

See [`lab/placeholder/marker.yaml`](../lab/placeholder/marker.yaml). `{work}` is the private folder of the attempt and `{token}` its token.

## Tests from Atomic Red Team

```sh
git clone --depth 1 https://github.com/redcanaryco/atomic-red-team
provefire import-atomic atomic-red-team/atomics my-drills 486e88ea-4f56-470f-9b57-3f4d73f39133
provefire lint my-drills
```

`provefire tests` lists 58 tests in 7 groups that ProveFire knows by name and SHA-256, and `provefire tests linux-first my-drills` downloads a group. For any other test, use your own copy as above.

`import-atomic` writes one drill file for each GUID and runs nothing. Read the command in the file. To approve it, add the sha256 that `lint` prints to `drills` in the scope. If the file changes later, the approval no longer counts. A test is refused if it is for neither Linux nor Windows, or needs root or an administrator, preparation, files of the library or a cleanup of its own. Atomic Red Team has its own licence (MIT) and is not part of ProveFire.

## The interface

`provefire ui [--port N] [--no-browser] [SUITE]`. Without a name, the suite is `provefire/suite.yaml` in your settings folder (`~/.config` on Linux, `~/Library/Application Support` on macOS, `%AppData%` on Windows). Next to it are `scope.yaml`, the folder `drills`, and `results` with one JSON report for each run, which `provefire diff` reads too. Before the setup replaces a file, it keeps the old one as `*.TIMESTAMP.old`.

- If no browser opens, or it says that it may not read the file, copy the address from the window into it. This can happen with a browser that is installed as a snap, such as Firefox on Ubuntu.
- A machine is reached with `ssh`, with a key that needs no password. ProveFire must be installed there. Sign in once by hand, so that the machine's fingerprint is known.
- To see whether a machine noted a test, its account must be able to read the activity log. On Debian and Ubuntu, `/var/log/audit/audit.log` belongs to the group `adm`. Without that, the step is shown as "not known".
- On the page "Tests" you can get more tests in groups. They come from Atomic Red Team at one fixed version on GitHub, and only files with the known SHA-256 are kept. None is approved by that.
- A password or key that you type stays in memory until ProveFire ends, unless you let the daily check keep it. On the command line it comes from the environment variable that the suite names.

## If something is wrong

| You see | Look at |
|---|---|
| "nothing in the machine's own log" | Is the sensor running, and does it record this kind of event? |
| "nothing in the SIEM", but the event is there | `token_fields`: the token must be in one of them. With Splunk: is the right index in `events_index`? |
| A new rule in Splunk raises no alert at first | Splunk can need some minutes until it runs a new search. Try again later |
| "does not add its alerts to the list of triggered alerts" | The action "Add to Triggered Alerts" of the saved search in Splunk |
| "this account may not read all of ..." | The index privileges above |
| "the manager only keeps alerts from level ..." | `log_alert_level` in Wazuh's `ossec.conf`, or the level of the rule |
| "a clock or a time zone is wrong" | The time on the machine, and the ingest pipeline |
| "an earlier run left something behind" | `provefire cleanup` on that machine, which lists what is left |
| "the agent does not have this version of drill" | Install the same version on both sides |
