# Plan

Written before the build. What comes next is in the [plan for 0.5.0](PLAN-0.5.md). The [README](../README.md) says what exists: OpenSearch does not, and the attacks come from Atomic Red Team. Windows, a web interface, Splunk and Sentinel came later than planned here.

ProveFire runs safe, simulated attacks on machines you are allowed to test and checks whether the right alert arrives. When an alert is missing, it says which part of the chain is broken.

## The gap it fills

Research of 23 December 2026, details and sources in [COMPARISON.md](COMPARISON.md):

- Libraries of simulated attacks exist and are large (Atomic Red Team, Caldera, Stratus Red Team). They run an attack. They do not check the alert.
- Open tools that do check the alert are tied to one product (Threatest to Datadog, contentctl to Splunk, Falco's event-generator to Falco) or need a platform of several services (OpenAEV).
- "Not detected" is where most of them stop. The person still has to find out whether the sensor, the shipping, the field names, the rule or its schedule is at fault. In Picus' 2026 numbers 58 % of simulated attacks were logged and 14 % raised an alert, so most failures sit between those steps.

**The one thing to do measurably better: name the broken step.** It is measured by breaking a real pipeline on purpose, one fault at a time, and counting how often the answer is right.

## Design

| Part | Decision |
|---|---|
| Form | One Go program without a server or database. The same file is the controller and the agent |
| Drill | A YAML file: several ways to do one technique, and harmless look-alikes that must not raise an alert |
| Proof | Every attempt runs in a folder whose name is a random token. The command stays exactly as an attacker would type it, and the token still appears in the event. An alert with the token is proof. Anything weaker is labelled as weaker |
| Diagnosis | Ran, recorded, shipped, on time, parsed, rule healthy, rule matches, alert raised, delivered. The first broken step is the cause |
| Reach | Local, SSH, Docker, Kubernetes, or any command that starts the agent |
| SIEMs | Elastic Security, OpenSearch, Wazuh, Splunk, Microsoft Sentinel, a file of JSON lines (Falco and others), and your own command |
| Results | Terminal, JSON, JUnit, HTML, Markdown, ATT&CK Navigator, and a comparison of two runs |

## Safety

1. Nothing runs without a scope file that names the machine, who approved it and until when. The machine's real identity is compared with it.
2. A drill can create new files that carry the token, and nothing else. It cannot change or delete an existing file through ProveFire, and the reviewed drills do not try to.
3. No drill contacts another machine. Network drills use the loopback address.
4. What an attack command prints is discarded, never stored. It could be a password hash.
5. Cleanup runs after success, failure, timeout, Ctrl+C and a lost connection. It is checked, not assumed. After a crash or a power cut, `provefire cleanup` finishes the job from a journal.

## Order

1. Drills, scope, agent, cleanup
2. Connectors, diagnosis, reports
3. A lab with real detection engines, and a benchmark that breaks it on purpose
4. Attack the tool itself, fix, document, release

## Not planned for the first version

Windows and macOS targets, attacks on cloud accounts, a web interface, and a way to run other people's attack code without a review.
