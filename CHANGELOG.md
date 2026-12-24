# Changelog

## 0.1.0

First version, a beta. Linux machines, Elastic Security and Wazuh.

- Scope file, drill format, agent with checked cleanup
- Elastic Security, Wazuh, and files of JSON lines
- Diagnosis in nine steps, a lab that breaks real systems on purpose
- Conversion of single tests from Atomic Red Team into drills
- The report names the programs that really started
- A separate review before the release found and fixed 21 faults. The most serious: the cleanup missed programs that dropped their environment, an unreadable place of delivery counted as a pass, and an Elastic account without rights looked like "no alert"
- Tests over SSH, with a broken connection, and with a full disk
- Reports as text, JSON, JUnit, Markdown, HTML and ATT&CK Navigator layer
