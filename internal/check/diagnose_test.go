package check

import (
	"reflect"
	"testing"
)

func chain(broken ...Step) map[Step]Finding {
	c := map[Step]Finding{}
	for _, s := range Chain {
		c[s] = Finding{State: OK}
	}
	for _, s := range broken {
		c[s] = Finding{State: Broken}
	}
	return c
}

func TestEverySingleFaultIsNamed(t *testing.T) {
	for _, s := range Chain[1:] {
		c := chain(s)
		if s != Delivered {
			c[Alerted] = Finding{State: Broken}
		}
		if d := Diagnose(c); d.Verdict != Missed || d.Cause != s || len(d.Suspects)+len(d.Also) != 0 {
			t.Errorf("%s: %+v", s, d)
		}
	}
}

func TestDiagnose(t *testing.T) {
	with := func(c map[Step]Finding, s Step, st State) map[Step]Finding {
		c[s] = Finding{State: st}
		return c
	}
	for name, c := range map[string]struct {
		in   map[Step]Finding
		want Diagnosis
	}{
		"all well":               {chain(), Diagnosis{Verdict: Detected}},
		"nothing known":          {nil, Diagnosis{Verdict: Inconclusive}},
		"drill failed":           {chain(Ran), Diagnosis{Verdict: Inconclusive, Cause: Ran}},
		"SIEM did not answer":    {with(chain(Shipped), Alerted, Unknown), Diagnosis{Verdict: Inconclusive}},
		"delivery not looked at": {with(chain(), Delivered, Unknown), Diagnosis{Verdict: Detected}},
		"two faults": {chain(Shipped, RuleReady, Alerted),
			Diagnosis{Verdict: Missed, Cause: Shipped, Also: []Step{RuleReady}}},
		"a missing field also stops the match": {chain(Parsed, Matched, Alerted), Diagnosis{Verdict: Missed, Cause: Parsed}},
		"no view of the machine's log": {with(chain(Shipped, Alerted), Recorded, Unknown),
			Diagnosis{Verdict: Missed, Cause: Shipped, Suspects: []Step{Recorded}}},
		"a later step proves an unknown one": {with(chain(RuleReady, Alerted), Recorded, Unknown),
			Diagnosis{Verdict: Missed, Cause: RuleReady}},
		"a rule test does not prove the shipping": {with(chain(Alerted), Shipped, Unknown),
			Diagnosis{Verdict: Missed, Cause: Alerted, Suspects: []Step{Shipped}}},
	} {
		if got := Diagnose(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v, want %+v", name, got, c.want)
		}
	}
}
