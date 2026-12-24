# Comparison with other tools

Read on 23 December 2026 from public pages, and checked again on 24 December except for the pages of detection-validation-pipeline, Cymulate, the event-generator, Atomic Red Team and Caldera. None of these tools was installed or measured for this page. "Not stated" means that the page that was read does not say it, not that the tool cannot do it.

**ProveFire is a beta.** It has no simulated attacks of its own. What its row says about alerts was [tested](../README.md#evidence) with Elastic and Wazuh, mostly with placeholder commands.

| Tool | Runs attacks | Checks the alert | Says why an alert is missing | Limits |
|---|---|---|---|---|
| [Atomic Red Team and Caldera](https://www.zscaler.com/blogs/cybersecurity-best-practices/comparing-red-team-platforms) | Yes | Not stated | Not stated | Caldera needs a server and an agent on each machine |
| [Threatest](https://github.com/DataDog/threatest) | Local, SSH, AWS, Stratus Red Team | Yes, with a unique id for each attempt | No, it reports that the alert was not found | Datadog alerts only |
| [Falco event-generator](https://pkg.go.dev/github.com/falcosecurity/event-generator@v0.12.0) | Yes | Yes (`test`) | Not stated | Falco only |
| [contentctl](https://raw.githubusercontent.com/splunk/contentctl/main/README.md) | Not stated | Yes, in a real Splunk | Not stated | Splunk only, no longer takes new features |
| [OpenAEV](https://www.helpnetsecurity.com/2026/01/05/openaev-open-source-adversarial-exposure-validation-platform/) | Yes, on Windows, Linux and macOS | Yes, through collectors | Not stated | Needs a database, search, queue and object storage |
| [detection-validation-pipeline](https://github.com/matt869/detection-validation-pipeline) | Replays by default, live behind a gate | Yes: Splunk, Elastic, OpenSearch, Sentinel | Three states: detected, visible, blind | 11 commits, no release |
| [Picus](https://www.picussecurity.com/platform/detection-rule-validation) (commercial) | Yes | Yes: Splunk, Sentinel, QRadar | Yes: broken log sources, rules that fail or are skipped, and whether the alert reaches the analyst | Paid product |
| [Cymulate](https://cymulate.com/uploaded-files/2026/05/Detection-Engineering-2026.pdf) (commercial) | Yes | Yes | Suggests rules. Causes not described | Paid product |
| ProveFire | Converts single Linux tests from Atomic Red Team, 12 run so far | Yes: Elastic, Wazuh, files of JSON lines | Nine steps, the first broken one is named | Beta. No Windows, no Splunk or Sentinel, no cloud. The web interface is for one person on one computer |

## Where the others are stronger

- Atomic Red Team, Caldera and the commercial products have far more attacks, and cover Windows.
- Stratus Red Team covers cloud accounts. ProveFire does not plan to.
- OpenAEV and the commercial products have a web interface for teams, scheduling and support.
- Checking the alert, a unique id for each attempt, and separating "no log" from "no rule match" are not new. Threatest and detection-validation-pipeline do them.

## What is worth building

A finer diagnosis than detected, visible or blind, in a free tool that shows how it was tested. Among the open tools read here, none describes one. Picus, a paid product, describes several of the same causes. It was not measured side by side with another tool, so no claim is made that it is. [Picus' 2026 report](https://www.helpnetsecurity.com/2026/08/12/picus-security-blue-report-2026/) found that 58 % of simulated attacks were logged and 14 % raised an alert, so many failures lie after the log. [Uetz et al.](https://arxiv.org/html/2311.10197v2) could fully evade 110 of 292 Sigma rules and partly evade 19, which is why one attempt for each technique is not enough.
