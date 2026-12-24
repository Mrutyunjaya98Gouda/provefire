package check

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/siem"
)

// fixed is a SIEM with one answer.
type fixed struct {
	match siem.Match
	err   error
}

func (f fixed) Events(context.Context, []string) (map[string][]siem.Event, error) { return nil, f.err }
func (f fixed) Alerts(context.Context, []string) (map[string][]siem.Alert, error) { return nil, f.err }
func (f fixed) Rule(context.Context, string) (*siem.Rule, error)                  { return nil, f.err }
func (f fixed) Match(context.Context, *siem.Rule, siem.Attempt) (siem.Match, error) {
	return f.match, f.err
}

func TestExplain(t *testing.T) {
	start := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	good := siem.Rule{ID: "1", Name: "R", Enabled: true, Lookback: time.Minute}
	with := func(change func(*siem.Rule)) *siem.Rule { r := good; change(&r); return &r }
	event := siem.Event{Time: start, Ingested: start.Add(time.Second)}
	boom := errors.New("boom")
	for name, c := range map[string]struct {
		rule              *siem.Rule
		ruleErr, alertErr error
		siem              fixed
		event             siem.Event
		ahead             time.Duration
		alert             bool
		status            Status
		cause             Step
		says              string
	}{
		"alert":                  {rule: &good, event: event, alert: true, status: StatusDetected},
		"alert, machine ahead":   {rule: &good, event: siem.Event{Time: start.Add(-time.Hour)}, ahead: time.Hour, alert: true, status: StatusDetected},
		"no such rule":           {ruleErr: siem.ErrNoRule, event: event, status: StatusMissed, cause: RuleReady, says: "no such rule"},
		"rule cannot be read":    {ruleErr: boom, event: event, status: StatusInconclusive},
		"alerts cannot be read":  {rule: &good, alertErr: boom, event: event, status: StatusInconclusive},
		"rule off":               {rule: with(func(r *siem.Rule) { r.Enabled = false }), siem: fixed{match: siem.Match{OK: true}}, event: event, status: StatusMissed, cause: RuleReady, says: "off"},
		"rule fails":             {rule: with(func(r *siem.Rule) { r.Problem = "bad" }), siem: fixed{match: siem.Match{OK: true}}, event: event, status: StatusMissed, cause: RuleReady, says: "bad"},
		"counting rule":          {rule: with(func(r *siem.Rule) { r.Untraceable = "counts" }), siem: fixed{err: siem.ErrCannot}, event: event, status: StatusInconclusive},
		"wrong clock":            {rule: &good, event: siem.Event{Time: start.Add(-3 * time.Hour)}, status: StatusMissed, cause: OnTime, says: "clock"},
		"late":                   {rule: &good, event: siem.Event{Time: start, Ingested: start.Add(2 * time.Minute)}, status: StatusMissed, cause: OnTime, says: "looks back"},
		"no match":               {rule: with(func(r *siem.Rule) { r.Warning = "careful" }), siem: fixed{match: siem.Match{Detail: "no"}}, event: event, status: StatusMissed, cause: Matched, says: "careful"},
		"missing field":          {rule: &good, siem: fixed{match: siem.Match{MissingFields: []string{"a.b"}}}, event: event, status: StatusMissed, cause: Parsed, says: "a.b"},
		"matches, but no alert":  {rule: &good, siem: fixed{match: siem.Match{OK: true}}, event: event, status: StatusMissed, cause: Alerted},
		"rule test not possible": {rule: &good, siem: fixed{err: boom}, event: event, status: StatusMissed, cause: Alerted},
	} {
		t.Run(name, func(t *testing.T) {
			a := &attempt{events: []siem.Event{event}, Result: Result{Attempt: &agent.Result{Outcome: agent.Ran, Started: start}}}
			a.events[0] = c.event
			a.alerts = []siem.Alert{{RuleID: "2", RuleName: "other"}}
			if c.alert {
				a.alerts = append(a.alerts, siem.Alert{RuleID: "1", Time: start.Add(5 * time.Second)})
			}
			a.Chain = map[Step]Finding{Ran: {State: OK}, Recorded: {State: OK}, Shipped: {State: OK}}
			r := &Runner{Suite: &Suite{}, SIEM: c.siem}
			r.explain(context.Background(), a, c.rule, c.ruleErr, c.alertErr, c.ahead)
			if a.Status != c.status || a.Diagnosis.Cause != c.cause || !strings.Contains(a.Chain[c.cause].Detail, c.says) {
				t.Errorf("%s at %q: %+v", a.Status, a.Diagnosis.Cause, a.Chain)
			}
			if want := 5 + c.ahead.Seconds(); c.alert && *a.Seconds != want {
				t.Errorf("%v seconds, want %v", *a.Seconds, want)
			}
		})
	}
}

// Silence is only good news if an alert could have come.
func TestLookalikes(t *testing.T) {
	quiet := func() map[Step]Finding {
		return map[Step]Finding{Recorded: {State: OK}, Shipped: {State: OK}, OnTime: {State: OK}, RuleReady: {State: OK}, Alerted: {State: Broken}}
	}
	set := func(s Step, st State) map[Step]Finding { c := quiet(); c[s] = Finding{State: st}; return c }
	both := set(Shipped, Unknown)
	both[Recorded] = Finding{State: Broken}
	for name, c := range map[string]struct {
		chain   map[Step]Finding
		noticed bool
		want    Status
	}{
		"quiet":                               {quiet(), false, StatusQuiet},
		"alert":                               {set(Alerted, OK), false, StatusFalseAlarm},
		"alerts not read":                     {set(Alerted, Unknown), true, StatusInconclusive},
		"event did not arrive":                {set(Shipped, Broken), true, StatusInconclusive},
		"arrival unknown":                     {set(Shipped, Unknown), false, StatusInconclusive},
		"arrival unknown, but the rule works": {set(Shipped, Unknown), true, StatusQuiet},
		"arrival unknown and not recorded":    {both, true, StatusInconclusive},
		"event had the wrong time":            {set(OnTime, Broken), true, StatusInconclusive},
		"rule is off":                         {set(RuleReady, Broken), false, StatusInconclusive},
		"rule unknown":                        {set(RuleReady, Unknown), false, StatusInconclusive},
		"rule unknown, but it noticed the attack": {set(RuleReady, Unknown), true, StatusQuiet},
	} {
		attack := &attempt{Result: Result{Rule: "R", Status: StatusMissed}}
		if c.noticed {
			attack.Status = StatusDetected
		}
		near := &attempt{Result: Result{Rule: "R", Lookalike: true, Chain: c.chain}}
		(&Runner{}).judgeLookalikes([]*attempt{attack, near})
		if near.Status != c.want {
			t.Errorf("%s: %s, want %s", name, near.Status, c.want)
		}
	}
}

// flaky shows an alert once and then loses it, as a rotated log does.
type flaky struct {
	fixed
	looks int
}

func (f *flaky) Alerts(context.Context, []string) (map[string][]siem.Alert, error) {
	if f.looks++; f.looks == 1 {
		return map[string][]siem.Alert{"t": {{RuleID: "1"}}}, nil
	}
	return nil, nil
}

func TestRotatedLogDoesNotHideAnAlert(t *testing.T) {
	s := &flaky{}
	a := &attempt{token: "t", Result: Result{Lookalike: true}}
	r := &Runner{Suite: &Suite{Wait: 30 * 1e6}, SIEM: s, Poll: 5 * time.Millisecond}
	if _, _, err := r.poll(context.Background(), []*attempt{a}, nil); err != nil || s.looks < 2 || len(a.alerts) != 1 {
		t.Errorf("%v, %d looks, %+v", err, s.looks, a.alerts)
	}
}

// partial can read this alert, but not another one.
type partial struct{ fixed }

func (partial) Alerts(context.Context, []string) (map[string][]siem.Alert, error) {
	return map[string][]siem.Alert{"t": {{RuleID: "1"}}}, errors.New("the results of another alert are gone")
}

func TestOneUnreadableAlertDoesNotHideAnother(t *testing.T) {
	a := &attempt{token: "t", Result: Result{Rule: "1"}}
	r := &Runner{Suite: &Suite{Wait: 5 * 1e6}, SIEM: partial{}, Poll: time.Millisecond, Log: func(string, ...any) {}}
	if _, _, err := r.poll(t.Context(), []*attempt{a}, nil); err == nil || len(a.alerts) != 1 {
		t.Errorf("%v %+v", err, a.alerts)
	}
}
