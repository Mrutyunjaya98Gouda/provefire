# Comparison with other tools

Read on 23 December 2026 from public pages. None of these tools was installed or measured for this page. "Not stated" means that the page that was read does not say it, not that the tool cannot do it.

**ProveFire is not finished.** It has no simulated attacks of its own, and none has been run. What its row says about alerts was [tested](../README.md#evidence) with Elastic and Wazuh, using placeholder commands.

| Tool | Runs attacks | Checks the alert | Says why an alert is missing | Limits |
|---|---|---|---|---|
| [Atomic Red Team and Caldera](https://www.zscaler.com/blogs/cybersecurity-best-practices/comparing-red-team-platforms) | Yes | Not stated | Not stated | Caldera needs a server and an agent on each machine |
| [Threatest](https://github.com/DataDog/threatest) | Local, SSH, AWS, Stratus Red Team | Yes, with a unique id for each attempt | Not stated | Datadog alerts only |
| [Falco event-generator](https://pkg.go.dev/github.com/falcosecurity/event-generator@v0.12.0) | Yes | Yes (`test`) | Not stated | Falco only |
| [contentctl](https://raw.githubusercontent.com/splunk/contentctl/main/README.md) | Not stated | Yes, in a real Splunk | Not stated | Splunk only, no longer takes new features |
| [OpenAEV](https://www.helpnetsecurity.com/2026/01/05/openaev-open-source-adversarial-exposure-validation-platform/) | Yes, on Windows, Linux and macOS | Yes, through collectors | Not stated | Needs a database, search, queue and object storage |
| [detection-validation-pipeline](https://github.com/matt869/detection-validation-pipeline) | Replays by default, live behind a gate | Yes: Splunk, Elastic, OpenSearch, Sentinel | Three states: detected, visible, blind | 11 commits, no release |
| [Picus](https://www.picussecurity.com/platform/detection-rule-validation) (commercial) | Yes | Yes: Splunk, Sentinel, QRadar | Reports broken log sources and rules that do not run | Paid product |
| [Cymulate](https://cymulate.com/uploaded-files/2026/05/Detection-Engineering-2026.pdf) (commercial) | Yes | Yes | Suggests rules. Causes not described | Paid product |
| ProveFire | **Not yet.** Converts single Linux tests from Atomic Red Team | Yes: Elastic, Wazuh, files of JSON lines | Nine steps, the first broken one is named | Unfinished. No Windows, no cloud, no web interface |

## Where the others are stronger

- Atomic Red Team, Caldera and the commercial products have far more attacks, and cover Windows.
- Stratus Red Team covers cloud accounts. ProveFire does not plan to.
- OpenAEV and the commercial products have a web interface, scheduling and support.
- Checking the alert, a unique id for each attempt, and separating "no log" from "no rule match" are not new. Threatest and detection-validation-pipeline do them.

## What is worth building

A finer diagnosis than detected, visible or blind. This is the one point where ProveFire tries to be better. It was not measured side by side with another tool, so no claim is made that it is. [Picus' 2026 report](https://www.helpnetsecurity.com/2026/08/12/picus-security-blue-report-2026/) found that 58 % of simulated attacks were logged and 14 % raised an alert, so many failures lie after the log. [Uetz et al.](https://arxiv.org/html/2311.10197v2) could fully evade 110 of 292 Sigma rules and partly evade 19, which is why one attempt for each technique is not enough.
