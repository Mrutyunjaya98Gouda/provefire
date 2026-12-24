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
