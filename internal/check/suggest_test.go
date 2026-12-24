package check

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/siem"
)

// helper is a SIEM that proposes one change and remembers for what.
type helper struct {
	fixed
	asked  int
	others []siem.Named
}

func (h *helper) Fix(_ context.Context, _ *siem.Rule, _ siem.Attempt, others []siem.Named) ([]siem.Fix, error) {
	h.asked++
	h.others = others
	return []siem.Fix{{Title: "change", Tested: true}}, errors.New("a second one could not be tried")
}

func TestSuggest(t *testing.T) {
	start := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		status Status
		cause  Step
		want   string
	}{
		"the query is wrong":  {StatusMissed, Matched, "change"},
		"a field is missing":  {StatusMissed, Parsed, "change"},
		"the rule is off":     {StatusMissed, RuleReady, "change"},
		"it came too late":    {StatusMissed, OnTime, "Let the rule look back further, because the events arrive late."},
		"nothing was sent":    {StatusMissed, Shipped, ""},
		"nobody knows":        {StatusInconclusive, Matched, ""},
		"everything is right": {StatusDetected, "", ""},
	} {
		ran := &agent.Result{Outcome: agent.Ran, Started: start}
		a := &attempt{events: []siem.Event{{Time: start, Ingested: start.Add(150 * time.Second)}}, Result: Result{Rule: "r", Drill: "d", Status: c.status, Diagnosis: &Diagnosis{Cause: c.cause}, Attempt: ran}}
		look := &attempt{Result: Result{Rule: "r", Drill: "d", Variant: "backup", Lookalike: true, Status: StatusMissed, Attempt: ran}}
		h := &helper{}
		(&Runner{SIEM: h, Log: t.Logf}).suggest(t.Context(), []*attempt{a, look}, map[string]*siem.Rule{"r": {ID: "1", Lookback: time.Minute}})
		got := ""
		if len(a.Fixes) > 0 {
			got = a.Fixes[0].Title
		}
		if got != c.want || len(look.Fixes) != 0 || h.asked > 1 || h.asked == 1 && (len(h.others) != 1 || h.others[0].Name != "backup") {
			t.Errorf("%s: %q, %+v", name, got, h)
		}
		if c.cause == OnTime && (a.Fixes[0].Tested || a.Fixes[0].After != "from: now-4m") {
			t.Errorf("%+v", a.Fixes[0])
		}
	}
}
