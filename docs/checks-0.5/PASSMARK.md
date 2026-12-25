# Pass marks, written 26 December 2026 (IST) before any prototype or test was run

Rivals were chosen from research first. Neither rsigma nor any prototype had been run when this was written.

## A. "Will the evidence still be there?"
Question for each situation: can somebody still read what happened on this machine 30 days ago?
Real Elasticsearch 9.2.3. Events are dated back, the damage is done with real operations (lifecycle policy, deleting, closing, changing).
Truth: of 200 ordinary events of that machine and kind around day 30, how many can still be found WITH their command line. Prototypes do not see this.
Situations (12): nothing broken; policy deletes after 7 days; policy says 90 but the old index was removed (like a size limit); one machine's events removed; one kind (network) removed; an event with a wrong old date hides that the rest is gone; a hole of days 20 to 40 with older events present; command line stripped from old events; old index closed; machine only 5 days old; 90 % of old events thinned out; the machine was quiet that day (nothing to find, nothing deleted).
Rivals, each in a strong form: (1) read the lifecycle setting, (2) oldest event per machine and kind, (3) count events per machine and kind on that day.
Marker: ProveFire's own four daily activities, looked up by token, with their fields compared with day 0.
BUILD IT needs all of:
- A1: marker right in at least 11 of 12. "Not known" is right only for the 5 day old machine.
- A2: never says "still there" when the evidence is gone.
- A3: right in at least 2 more situations than the BEST single rival.
- A4: the question can be answered without a new service and without writing anything else to the alarm system.
If A3 fails but A1 and A2 hold, a cheaper form (reading only) must be considered instead of the marker.

## B. "Quiet noisy alerts safely"
10 rules in a real Elastic Security 9.2.3, real Linux audit events, harmless jobs of two service accounts as noise, tests from Atomic Red Team that Mrutyunjaya approved (exact wording) as attacks.
Given to each tool: about 20 noise events for each rule, and ONE run of the attack as "nobody" (what ProveFire has).
Kept back: a later round of the jobs with other values, and the same attacks run under the two service accounts.
Rival: rsigma `rule tune` (timescale/rsigma), which proposes a filter and checks it against given attack events.
BUILD IT needs all of:
- B1: at least 80 % of the kept back noise is gone in at least 8 of 10 rules.
- B2: with the exception really in place in Elastic, a new ProveFire run still raises the alarm, 10 of 10 (rules without a proposal count as kept).
- B3: every kept back attack that the exception hides was announced before. Not one silent loss.
- B4: rsigma hides at least 2 kept back attacks without a warning, or cannot propose anything, in rules where ours does better. If rsigma does as well, DROP IT and point people to rsigma.
- B5: noise removed is not more than 10 points below rsigma in total.
One attack test never covers every variation. No result here may be called "safe".
