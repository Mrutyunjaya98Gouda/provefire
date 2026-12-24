# Decisions

1. **The token is in the name of the working folder.** A token in the command would change what the rule sees. Linux audit, Auditbeat, Elastic and Wazuh all keep the folder. A sensor that does not record it cannot be traced.
2. **The token is one word of letters and digits.** Search engines split words at dashes.
3. **The SIEM is asked whether the rule matches** (Elastic's rule preview, Wazuh's rule test). A copy of the rule language in ProveFire would have its own mistakes.
4. **"Unknown" is an answer.** Rules that count events do not name them in the alert. Guessing by time would be wrong on a busy system.
5. **Only an event that arrived proves the step before it.** The first version took any later success as proof. The Wazuh lab showed that this hides a stopped collector, because Wazuh's rule test uses the machine's own log.
6. **The agent runs under the connection.** If the connection ends, the agent cleans up and exits. There is no service to maintain on the tested machine.
7. **No way to skip the certificate check.** Self-signed servers can be pinned.
8. **Attacks come from Atomic Red Team, and each one is approved.** The owner decided this on 24 December 2026. ProveFire holds no copy of the library. It converts single tests from the user's copy, and the approval is bound to the exact text.
9. **The report names the programs that really started.** A shell script can end without an error although the program that it needs is not installed. The first real tests showed this: the rule looked wrong, and the program was missing.
10. **Tests with their own cleanup are refused.** After a crash, ProveFire would have to run a stored command to undo them, and could not check the result.
11. **The agent adopts orphans.** A token in the environment is not enough, because a program can start another one with an empty environment. The review showed that the cleanup then said "ok" while the program ran on. Now the kernel hands every orphan of a drill to the agent.
12. **A look-alike is only "quiet" if an alert could have come:** its event arrived, on time, and the rule is known to work. Anything else is "inconclusive".
13. **ProveFire asks Elasticsearch for its rights before a search.** A search leaves out an index that the account may not read, and the empty answer looks like "no alert".
14. **One CodeQL finding is accepted: `go/disabled-certificate-check` in `internal/siem/http.go`.** With `pin_sha256`, Go's usual check is switched off and replaced by a stricter one: the server must show exactly the pinned certificate. `TestPinnedCertificate` shows that the right one is accepted, and that a wrong pin and a missing pin are refused.
15. **The interface is a local web page, not a desktop app.** It is part of the one program, needs no second installation, and works on Windows, macOS and Linux. A hosted service would hold passwords and blind spots of other people.
16. **The secret of the interface is sent as a header, not as a cookie.** Browsers do not separate cookies by port, so a server of another user on the same computer would get it.
17. **"Get the basic tests" narrows decision 8.** ProveFire still holds no copy of the library. It knows the SHA-256 of 12 converted tests, downloads them from one fixed version, and refuses anything else. A person still reads and approves each one.
18. **A second CodeQL finding is accepted: a "weak hash of a password" in `internal/ui/setup.go`.** The hash is the fingerprint of a server's certificate, which is public. No password is hashed there.
