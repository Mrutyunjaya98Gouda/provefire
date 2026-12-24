# Security

Please report a weakness privately to the owner of this repository, not in a public issue. There has been no independent security review.

## What is protected, and how it is tested

| Risk | Protection | Test |
|---|---|---|
| A run on a machine without permission | The scope names each machine, the approver and an end date. The machine reports its own name and id before anything runs | `TestNothingRunsWithoutPermission`, `TestAllowHost` |
| A changed or unreviewed drill | The scope pins its SHA-256. The agent also needs `--allow-custom` | `TestAllowDrill`, `TestServe` |
| Something is left behind | Cleanup after success, failure, timeout, a lost connection and a killed agent. The result is checked, and a failed cleanup stops the run | `TestRun`, `TestLostConnectionStopsAndCleans`, `TestKilledAgentIsCleanedLater`, `TestProcessThatKeepsStartingPrograms`, `TestFailedCleanupIsReported` |
| An existing file is overwritten or deleted | An announced file must not exist, and its name must carry the token. A changed journal cannot name other files | `TestExistingFileIsLeftAlone`, `TestRecoverChecksTheJournal` |
| Another user prepares the folder in `/tmp` | The folder must belong to this user, mode 0700, and not be a link | `TestPrivateDirRefusesOthers` |
| Secrets in a report | Output of commands is counted and discarded | `TestOutputIsOnlyCounted` |
| Passwords | Only from environment variables. No unencrypted connection except to this machine, no redirects, no way to skip the certificate check | `TestClientRefusesUnsafeAddresses`, `TestPinnedCertificate` |
| A report that attacks its reader | Text is escaped in every form | `TestReportForms` |
| A full disk | Nothing runs if the cleanup journal cannot be written | `TestFullDiskForTheJournal`, `TestFullDiskForTheDrill` |
| A broken SIEM looks like a good result | Failures are "inconclusive" and set the exit code | `TestBrokenSIEMIsNotAPass` |

## What is not protected

- **A drill is a program.** The checks on a drill find mistakes, such as an address on the internet. They are not a sandbox, and a hostile drill can get around them. Read a drill before you pin it.
- **A sudo rule for the agent gives away root** if it includes `--allow-custom`. Without it, the agent only runs drills that are part of the program.
- Whoever can write the scope file can give permission. Keep it in a repository with reviews.
- A report lists your blind spots. It is written so that only its owner can read it. Where you copy it is up to you.
- After a power cut, files stay until `provefire cleanup` or the next run.
