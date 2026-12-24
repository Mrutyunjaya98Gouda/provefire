# Changelog

## 0.4.0

- **Windows machines** can be tested, with Sysmon. The agent, the cleanup, the blind spots and the search in the event log work there
- **Splunk Enterprise** as an alarm system, and **Microsoft Sentinel**, which was never tried with the real service
- **Suggested changes** for a rule that missed a test: tried with Elastic and Splunk before they are shown, only proposed with Wazuh. ProveFire never changes a rule
- **Daily check** (`provefire daily`, `provefire schedule`, and a page) that writes by email or Slack only when something changes
- **History** and **Coverage**: since when each alarm works, and which ATT&CK techniques have a test
- **46 more tests** of Atomic Red Team in 6 groups, 17 for Linux and 29 for Windows (`provefire tests`)
- **Installers** for Linux, macOS and Windows with one command, and packages for Debian, Ubuntu, Fedora and their relatives
- A drill that names no time limit gets two minutes instead of 30 seconds
- The agent and the controller must be the same version, as before
- A separate review of all this found and fixed 18 faults before the release. The most serious: with Splunk and Sentinel, an alert that another program had set off just before the test counted as the test's own, a search that Splunk ended early looked like "no alert", a daily check that hung or could not read its files told nobody, and `secrets.json` could be read by other accounts on Windows
- A drill that names the address where clouds serve credentials must be `curl -q` with a detour to this computer and a few simple options. Before, other options, the environment or a `.curlrc` could undo the detour
- Addresses such as `http://127.0.0.1@example.com/` and `http://127.example.com/` no longer count as this computer

## 0.3.0

- `provefire blind-spots`, and "Blind spots" in the browser: tries harmless everyday activity and says whether the sensors see it, leave a kind out, send nothing, or do not run. What cannot be found out is unknown
- `sensors` in a target names the programs that must run there
- The token is also found in the hexadecimal command lines of Linux audit in Wazuh's archives
- The agent speaks a new protocol: install the same version on both sides

## 0.2.0

- `provefire ui`: ProveFire in the browser, with a setup helper, approval of each test, and results in plain words. The server answers only the tab that it opened
- The side that starts the checks also runs on Windows and macOS. Tested machines stay Linux
- 12 basic tests of Atomic Red Team can be fetched with one button, each checked against its known SHA-256
- An agent that cannot start always gives its reason. Over SSH it was sometimes missing
- A wrong certificate is reported at once, not after seven seconds
- A separate review of the interface found and fixed 14 faults. The most serious: a result with a word that the page did not know counted as "All alarms went off", the start could delete a file named `open.html` next to the suite, and a typed key could go to an address that the page had not shown
- `plan` replaces more characters that nobody sees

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
