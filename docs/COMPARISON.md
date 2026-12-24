# Comparison with other tools

Read on 23 December 2026 from public pages, and checked again on 24 December except for the pages of detection-validation-pipeline, Cymulate, the event-generator, Atomic Red Team and Caldera. None of these tools was installed or measured for this page. "Not stated" means that the page that was read does not say it, not that the tool cannot do it.

**ProveFire is a beta.** It has no simulated attacks of its own. What its row says about alerts was [tested](../README.md#evidence) with Elastic, Wazuh and Splunk Enterprise, mostly with placeholder commands.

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
| ProveFire | Converts single tests for Linux and Windows from Atomic Red Team, 58 run so far | Yes: Elastic, Wazuh, Splunk, files of JSON lines. Sentinel only from its documents, never tried | Nine steps, the first broken one is named. Suggests a small change of the rule, tried with Elastic and Splunk | Beta. No cloud accounts, no attack chains. The web interface is for one person on one computer |

## Checking the sensors themselves

Read on 24 December 2026. None of these was installed or measured, except Wazuh in the lab.

| Tool | What it checks | What its page does not describe |
|---|---|---|
| [LimaCharlie's silent sensor search](https://limacharlie.io/blog/detect-silent-sensors-edr-telemetry-gaps-with-limacharlie) | When each sensor last spoke to the cloud | Test activity. A sensor that is connected but leaves things out |
| [Elastic's rule for telemetry loss](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/cross-platform/defense_evasion_missing_events_after_alert) | An alert of Elastic Defend with no event from that host afterwards | Hosts without an alert |
| [`elastic-endpoint status`](https://www.elastic.co/docs/troubleshoot/security/elastic-defend) | Health of the parts and of the policy, by the product itself | Whether events arrive |
| [Wazuh's log collector state](https://documentation.wazuh.com/current/user-manual/reference/statistics-files/wazuh-logcollector-state.html) | Events and drops for each source, by the product itself | Activity that no source records |
| [Coalmine](https://www.zscaler.com/blogs/product-insights/coalmine) (Red Canary, now Zscaler) | Scheduled harmless tests on its own virtual machines, with several sensors | Use on your own machines |
| [opseclint](https://docs.rs/crate/opseclint/1.3.0) | Predicts from a command what a sensor should record. Runs nothing | Whether a real sensor does |

Test signals and silence alarms are not new. ProveFire adds a small, free way to try single kinds of activity on your own machine and to tell "stopped", "not sent" and "left out" apart. No claim is made that nobody else does this: the search was short. Vendors' own checks see inside their product and run all the time, which ProveFire does not.

## Where the others are stronger

- Atomic Red Team, Caldera and the commercial products have far more attacks. ProveFire takes only tests that need no administrator and no preparation, which leaves out most of the serious ones.
- Stratus Red Team covers cloud accounts. ProveFire does not plan to.
- OpenAEV and the commercial products have a web interface for teams, and support. The daily check of ProveFire is one command on one computer.
- Checking the alert, a unique id for each attempt, and separating "no log" from "no rule match" are not new. Threatest and detection-validation-pipeline do them.

## What is worth building

A finer diagnosis than detected, visible or blind, in a free tool that shows how it was tested. Among the open tools read here, none describes one. Picus, a paid product, describes several of the same causes. It was not measured side by side with another tool, so no claim is made that it is. [Picus' 2026 report](https://www.helpnetsecurity.com/2026/08/12/picus-security-blue-report-2026/) found that 58 % of simulated attacks were logged and 14 % raised an alert, so many failures lie after the log. [Uetz et al.](https://arxiv.org/html/2311.10197v2) could fully evade 110 of 292 Sigma rules and partly evade 19, which is why one attempt for each technique is not enough.
