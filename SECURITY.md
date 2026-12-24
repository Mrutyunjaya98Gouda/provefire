# Security

Please report a weakness privately, not in a public issue: on the [Security tab](https://github.com/Mrutyunjaya98Gouda/provefire/security) with "Report a vulnerability". If that button is missing, open an issue that only asks for a private contact. There has been no independent security review.

## What is protected, and how it is tested

| Risk | Protection | Test |
|---|---|---|
| A run on a machine without permission | The scope names each machine, the approver and an end date. The machine reports its own name and id before anything runs | `TestNothingRunsWithoutPermission`, `TestAllowHost` |
| A changed or unreviewed drill | The scope pins its SHA-256. The agent also needs `--allow-custom` | `TestAllowDrill`, `TestServe` |
| Something is left behind | Cleanup after success, failure, timeout, a lost connection and a killed agent. The result is checked, and a failed cleanup stops the run | `TestRun`, `TestLostConnectionStopsAndCleans`, `TestKilledAgentIsCleanedLater`, `TestProcessThatKeepsStartingPrograms`, `TestCleanupFindsProgramsWithoutTheToken`, `TestRecoverFindsAProgramByItsFolder`, `TestFailedCleanupIsReported` |
| Another program runs than the one that was approved | Programs are looked up in a fixed PATH, not in that of the person who starts the agent. `plan` shows the command, what is prepared before it, and its environment | `TestProgramComesFromTheFixedPath`, `TestPlanShowsEverything` |
| An existing file is overwritten or deleted | An announced file must not exist, and its name must carry the token. A changed journal cannot name other files | `TestExistingFileIsLeftAlone`, `TestRecoverChecksTheJournal` |
| Another user prepares the folder in `/tmp` | The folder must belong to this user, mode 0700, and not be a link | `TestPrivateDirRefusesOthers` |
| The look for blind spots harms a sensor or hides a problem | It only reads processes, systemd and the kernel's audit state (checked with `strace`: no write, no signal to another program, two questions to the kernel). The activities are fixed, need the scope, and are cleaned up like any drill. What is unknown never counts as good | `TestDrillsAreHarmless`, `TestFileIsNeverReplaced`, `TestBlindSpotsNeedPermission`, `TestJudgeMachine`, `TestSeenIsNotEnough`, `TestARemovalDoesNotShowACreation`, `TestBrokenAnswersAboutSensors`, `TestBlindSpotsNeverLookBetter` |
| Secrets in a report | Output of commands is counted and discarded | `TestOutputIsOnlyCounted` |
| Passwords | Only from environment variables. No unencrypted connection except to this machine, no redirects, no way to skip the certificate check | `TestClientRefusesUnsafeAddresses`, `TestPinnedCertificate` |
| A report that attacks its reader | Text is escaped in every form | `TestReportForms` |
| A full disk | Nothing runs if the cleanup journal cannot be written | `TestFullDiskForTheJournal`, `TestFullDiskForTheDrill` |
| A broken SIEM looks like a good result | Failures are "inconclusive" and set the exit code. That includes missing rights, a partial search, a half-written line and an unreadable place of delivery | `TestBrokenSIEMIsNotAPass`, `TestIncompleteAnswerIsAnError`, `TestUnreadableLineIsNotSilence`, `TestUnreadableDeliveryIsNotAPass`, `TestLookalikes` |
| A search of Splunk changes something | Before ProveFire runs the search of a rule, Splunk's parser takes it apart. Only commands from a list that read and calculate are run. Searches inside others are refused | `TestSplunkAlerts`, `TestSplunkRules` |
| A suggested change makes a rule worse | It is only shown. With Elastic and Splunk it was tried on the test and the look-alikes. A person makes the change | `TestElasticFix`, `TestSplunkFixIsTried`, `TestSplunkChanges`, `TestWazuhFixIsNotCalledTested` |
| The daily check runs without permission | It uses the same scope and approvals as any run. If the permission has ended, nothing runs and the message says so | `TestOnce`, `TestNothingRunsWithoutPermission` |
| An alert of something else counts for a test | The event must have arrived before the alert | `TestSplunkAlertBeforeTheEventArrived`, `TestSentinelAlertBeforeTheEventArrived` |
| Another account decides what root checks every day | The program, the suite, the permission, the drills and their folders must belong to root | `TestOnlyRoot`, `TestRootsFilesAreAllChecked` |
| The daily check breaks and nobody notices | It says so itself, also if it hangs or cannot read its own files. The page shows a plan that is late | `TestEndlessCheckIsNews`, `TestDamagedStateIsTold`, `TestLateAlsoIfNoneEverRan`, `TestDailyWithoutItsSecretsIsTold` |
| A message tells too much | It holds fixed words and the names of the test and the machine. Email is always encrypted. The address of a Slack webhook is treated as a password | `TestOnlyNews`, `TestSlack`, `TestEmailNeedsEncryption` |
| A program of a drill outlives the agent on Windows | Windows ends it with the job object. It is in the job before its first instruction | `TestRunOnWindows`, `TestKilledAgentOnWindows` |
| A changed download | The installers and "Get more tests" compare it with a known SHA-256 | the CI job `test` and `desktop`, `TestPackKeepsOnlyKnownTests` |
| A dead network holds the run for ever | The agent must answer within the time of the drill and one minute | `TestAgentThatHangs` |

## The interface in the browser

`provefire ui` starts a web server on your own computer. It can start approved tests, so it must answer nobody else.

| Risk | Protection | Test |
|---|---|---|
| Another computer connects | It listens on 127.0.0.1 only, on a new port each time | `TestListensOnThisComputerOnly` |
| Another website in the same browser sends requests | Each request for data needs a secret of 256 bits in a header. Requests from another origin are refused, and only JSON is accepted | `TestOnlyThePageGetsAnswers`, `TestRequestsMustBeJSON`, `TestOtherWebsiteInTheSameBrowser` |
| A foreign name that points to 127.0.0.1 (DNS rebinding) | Only the exact numeric address is accepted as host | `TestOnlyThePageGetsAnswers` |
| Another user of the computer | The secret is new at each start. It is in no cookie, because browsers send cookies to other ports too, and in no argument of a program, which others could read. The browser gets it from a file that is deleted at the end. On Linux and macOS only you can read it. On Windows it has the rights of its folder, which by default is in your own profile | `TestTheAddressIsNotAnArgument`, `TestPagesHoldNoSecretAndAreProtected` |
| Another user takes over the port after ProveFire has ended | Before each request, the page asks for a proof that only the real ProveFire can calculate. Without it, the page sends neither the secret nor what you typed | `TestTabTellsNothingToAnImpostor` |
| The page is shown inside another one, to steal a click | Frames are forbidden | `TestOtherWebsiteInTheSameBrowser` |
| A test runs that nobody approved, or a file changes between reading and pressing | An approval is bound to the SHA-256 that was shown, a run to all files that were shown. The engine checks scope and approval again. A new setup replaces only the one that was shown, and a changed list of computers needs a new yes | `TestApproval`, `TestNothingStartsWithoutApproval`, `TestSetupRenewsOnlyWhatItShowed`, `TestConsentCoversTheComputersThatWereNamed` |
| Text from a file, a rule or a machine becomes part of the page, or hides a command | It is only ever inserted as text. Invisible characters are replaced, characters outside the English alphabet in a command are named, and words with a meaning for a shell are shown in quotes | `TestWholeWayInABrowser`, `TestApproval`, `TestCommandsCannotBeMisread`, `TestResultPageStaysHonest` |
| An SSH address or a path that is really an option or a command | Only plain names and paths are accepted | `TestSetupRefuses` |
| A password or key gets out | It stays in memory, is never sent back to the page, and goes only to the address that the page showed. All servers show their certificate first. If one is unknown, expired or made out for another address, the page says so, and nothing secret is sent before you confirm it | `TestSetupFromNothing`, `TestConnectInABrowser`, `TestTypedKeyGoesOnlyWhereThePageSaid`, `TestUnknownCertificateIsExplainedBeforeTheKeyIsSent` |
| A changed test from the download | Only files with the known SHA-256 are kept | `TestPackKeepsOnlyKnownTests` |
| Something unknown looks like a success | Every state of the engine is drawn and checked in a real browser. A status that this version does not know counts as no answer | `TestUnknownNeverLooksLikeSuccess`, `TestResultsThatCannotBeReadStayVisible`, `TestResultPageStaysHonest`, `TestSummaryCountsEveryResult` |

What this does not stop: a program that runs under your own account, the administrator of the computer, and an extension of your browser that may read every page. The address in the window contains the secret, so do not share a picture of it. The proof before each request needs a browser with the Web Crypto API. In one without it, the page works without the proof, so close the tab when ProveFire has ended.

## What is not protected

- **Passwords that the daily check keeps** lie unencrypted in `secrets.json`, readable for your account only (on Windows by its access list, `TestSecretsAreForThisAccountOnWindows`). A program under your account can read them, and so can an administrator. Without the daily check there is no such file.
- **On Windows, a drill can ask a service to start a program**, for example the Task Scheduler. That program is not in the job, and the agent does not find it. None of the known tests does this.
- **The installer trusts the release on GitHub.** It would not notice a release that somebody replaced together with its checksums. `gh attestation verify` does.

- **A drill is a program.** The checks on a drill find mistakes, such as an address on the internet. They are not a sandbox, and a hostile drill can get around them. Read a drill before you pin it.
- **A sudo rule for the agent gives away root** if it includes `--allow-custom`. Without it, the agent only runs drills that are part of the program.
- Whoever can write the scope file can give permission. Keep it in a repository with reviews.
- A report lists your blind spots. It is written so that only its owner can read it. Where you copy it is up to you.
- **After a killed agent, one kind of program can stay:** one that dropped the token from its environment and also left its folder. While the agent lives, it finds such a program as its descendant.
- After a power cut, files stay until `provefire cleanup` or the next run.
