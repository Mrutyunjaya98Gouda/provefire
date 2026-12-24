package check

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/scope"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/siem"
)

// Report is the result of one run. Its JSON form is stable within a schema.
type Report struct {
	Schema   int       `json:"schema"`
	Version  string    `json:"version"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Approval string    `json:"approval"`
	Hosts    []Host    `json:"hosts"`
	Results  []Result  `json:"results"`
}

// Host is a machine that was tested, or not.
type Host struct {
	Target     string `json:"target"`
	Hostname   string `json:"hostname,omitempty"`
	ClockAhead string `json:"clock_ahead,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Result is one attempt and its answer.
type Result struct {
	Target     string           `json:"target"`
	Drill      string           `json:"drill"`
	Name       string           `json:"name"`
	Techniques []string         `json:"techniques"`
	Variant    string           `json:"variant"`
	Change     string           `json:"change,omitempty"`
	Lookalike  bool             `json:"lookalike,omitempty"`
	Rule       string           `json:"rule"`
	Status     Status           `json:"status"`
	Diagnosis  *Diagnosis       `json:"diagnosis,omitempty"`
	Chain      map[Step]Finding `json:"chain,omitempty"`
	Seconds    *float64         `json:"seconds_to_alert,omitempty"`
	KnownGap   string           `json:"known_gap,omitempty"`
	Note       string           `json:"note,omitempty"`
	Attempt    *agent.Result    `json:"attempt,omitempty"`
	// Programs lists what the machine's own log saw starting. A program that is
	// not installed is missing here, although the shell around it ran.
	Programs []string `json:"programs,omitempty"`
	// Fixes are changes of the rule that would help. None has been made.
	Fixes []siem.Fix `json:"fixes,omitempty"`
}

// Status is the answer in one word.
type Status string

const (
	StatusDetected     Status = "detected"
	StatusMissed       Status = "missed"
	StatusQuiet        Status = "quiet"       // a look-alike raised no alert
	StatusFalseAlarm   Status = "false-alarm" // a look-alike raised one
	StatusInconclusive Status = "inconclusive"
)

// Runner runs a suite.
type Runner struct {
	Suite   *Suite
	Scope   *scope.Scope
	Drills  []*drill.Drill
	SIEM    siem.SIEM
	Self    []string // command that starts the agent on this machine
	Version string
	Poll    time.Duration
	Log     func(format string, a ...any)
	// Notify, if set, hears of each stage before it begins.
	Notify func(Progress)
}

// Stage is a part of the work on one machine.
type Stage string

const (
	StageConnect Stage = "connect"
	StageTest    Stage = "test"
	StageWait    Stage = "wait"
	StageExplain Stage = "explain"
)

// Progress says what a run is about to do.
type Progress struct {
	Target string
	Stage  Stage
	Drill  string // only for StageTest
}

func (r *Runner) notify(target string, s Stage, drill string) {
	if r.Notify != nil {
		r.Notify(Progress{target, s, drill})
	}
}

type attempt struct {
	Result
	token  string
	source *drill.Drill
	alerts []siem.Alert
	events []siem.Event
	log    []string
}

// maxSkew is how wrong an event time can be before it is reported.
const maxSkew = time.Minute

// Run performs all checks. It returns a report even if some could not be made.
func (r *Runner) Run(ctx context.Context) (*Report, error) {
	rep := &Report{Schema: 1, Version: r.Version, Started: time.Now().UTC(),
		Approval: r.approval()}
	byID := map[string]*drill.Drill{}
	for _, d := range r.Drills {
		byID[d.ID] = d
	}
	// Everything is checked before anything runs.
	if err := r.CheckDrills(); err != nil {
		return nil, err
	}
	var all []*attempt
	for _, t := range r.Suite.Targets {
		as, s, h := r.target(ctx, t, byID)
		rep.Hosts = append(rep.Hosts, h)
		all = append(all, as...)
		if s != nil {
			defer s.close()
			r.watch(ctx, as, s)
		}
	}
	for _, a := range all {
		r.gap(&a.Result)
		rep.Results = append(rep.Results, a.Result)
	}
	rep.Finished = time.Now().UTC()
	return rep, ctx.Err()
}

func (r *Runner) approval() string {
	return fmt.Sprintf("%s for %s, until %s", r.Scope.ApprovedBy, r.Scope.Owner, r.Scope.Expires.Format(time.DateOnly))
}

// CheckDrills reports the first drill of the suite that is missing or not
// approved, or does not fit the system of a target.
func (r *Runner) CheckDrills() error {
	used := map[string]bool{}
	for _, c := range r.Suite.Checks {
		i := slices.IndexFunc(r.Drills, func(d *drill.Drill) bool { return d.ID == c.Drill })
		if i < 0 {
			return fmt.Errorf("there is no drill %q", c.Drill)
		}
		d := r.Drills[i]
		if err := r.Scope.AllowDrill(d); err != nil {
			return err
		}
		fits := false
		for _, t := range r.Suite.Targets {
			if !c.Applies(t, d) {
				continue
			}
			if t.OS() != d.System() {
				return fmt.Errorf("the drill %q is for %s, but the target %q has %s", d.ID, d.System(), t.Name, t.OS())
			}
			used[t.Name], fits = true, true
		}
		if !fits {
			return fmt.Errorf("the drill %q is for %s, and no target has that system", d.ID, d.System())
		}
	}
	for _, t := range r.Suite.Targets {
		if !used[t.Name] {
			return fmt.Errorf("no check is for the target %q, so it would not be tested", t.Name)
		}
	}
	return nil
}

// Reach starts the agent of a target, checks the permission for that machine and
// ends the agent again. No drill runs.
func (r *Runner) Reach(ctx context.Context, t Target) error {
	custom := slices.ContainsFunc(r.Drills, func(d *drill.Drill) bool { return !d.Builtin })
	s, err := dial(ctx, r.command(t, custom))
	if err != nil {
		return err
	}
	defer s.close()
	return r.admit(t, s)
}

// Probe asks an agent which machine it is on and which sensors run there, and
// ends it again. No drill runs.
func Probe(ctx context.Context, command []string) (agent.Hello, []string, error) {
	s, err := dial(ctx, command)
	if err != nil {
		return agent.Hello{}, nil, err
	}
	defer s.close()
	var running []string
	for _, x := range lookAtSensors(ctx, s, nil).Sensors {
		if x.State == agent.SensorRunning && targetName.MatchString(x.ID) {
			running = append(running, x.ID)
		}
	}
	return s.hello, running, nil
}

// command starts the agent of a target.
func (r *Runner) command(t Target, custom bool) []string {
	if len(t.Agent) > 0 {
		return t.Agent
	}
	command := slices.Clone(r.Self)
	if t.HostLog != "" {
		command = append(command, "--host-log", t.HostLog)
	}
	if custom {
		command = append(command, "--allow-custom")
	}
	return command
}

// admit checks that a machine may be tested and is clean.
func (r *Runner) admit(t Target, s *session) error {
	if (s.hello.OS == drill.Windows) != (t.OS() == drill.Windows) {
		return fmt.Errorf("the suite says that this machine has %s, but it has %s", t.OS(), s.hello.OS)
	}
	if err := r.Scope.AllowHost(s.hello.Hostname, s.hello.MachineID, time.Now()); err != nil {
		return err
	}
	for _, l := range s.hello.Leftover {
		if !l.OK {
			return fmt.Errorf("an earlier run left something behind, so nothing new was started: %s", strings.Join(l.Left, ", "))
		}
	}
	return nil
}

func newToken() string {
	var b [8]byte
	_, _ = rand.Read(b[:]) // never fails since Go 1.24
	return "pf" + hex.EncodeToString(b[:])
}

func (r *Runner) target(ctx context.Context, t Target, byID map[string]*drill.Drill) ([]*attempt, *session, Host) {
	h := Host{Target: t.Name}
	var as []*attempt
	for _, c := range r.Suite.Checks {
		d := byID[c.Drill]
		if !c.Applies(t, d) {
			continue
		}
		for i, v := range slices.Concat(d.Attack, d.Lookalike) {
			as = append(as, &attempt{token: newToken(), source: d, Result: Result{
				Target: t.Name, Drill: d.ID, Name: d.Name, Techniques: d.Techniques, Variant: v.ID,
				Change: v.Change, Lookalike: i >= len(d.Attack), Rule: c.Rule, Status: StatusInconclusive,
			}})
		}
	}
	fail := func(s *session, err error) ([]*attempt, *session, Host) {
		if s != nil {
			s.close()
		}
		h.Error = err.Error()
		for _, a := range as {
			a.Note = "nothing ran: " + h.Error
		}
		return as, nil, h
	}
	r.notify(t.Name, StageConnect, "")
	s, err := dial(ctx, r.command(t, slices.ContainsFunc(as, func(a *attempt) bool { return !a.source.Builtin })))
	if err != nil {
		return fail(nil, err)
	}
	h.Hostname = s.hello.Hostname
	if s.ahead.Abs() > time.Second {
		h.ClockAhead = s.ahead.Round(time.Second).String()
	}
	if err := r.admit(t, s); err != nil {
		return fail(s, err)
	}
	for i, a := range as {
		r.Log("%s: %s/%s", t.Name, a.Drill, a.Variant)
		r.notify(t.Name, StageTest, a.Drill)
		step := &agent.Step{Token: a.token, Drill: a.Drill, Variant: a.Variant, Digest: a.source.Digest}
		if !a.source.Builtin {
			step.Source = a.source.Source
		}
		v, _, _ := a.source.Find(a.Variant)
		reply, err := s.ask(ctx, cmp.Or(time.Duration(v.Timeout), agent.DefaultTimeout), agent.Request{Step: step})
		if err != nil || reply.Result == nil {
			a.Note = fmt.Sprintf("the agent gave no result: %v", err)
			if ctx.Err() != nil || errors.Is(err, context.Canceled) {
				for _, rest := range as[i:] {
					rest.Note = "cancelled"
				}
				return as, s, h
			}
			continue
		}
		a.Attempt = reply.Result
		if !a.Attempt.Cleanup.OK {
			// Do not add more to a machine that could not be cleaned.
			for _, rest := range as[i+1:] {
				rest.Note = "not started, because the cleanup before it failed"
			}
			break
		}
	}
	return as, s, h
}

func (a *attempt) ran() bool { return a.Attempt != nil && a.Attempt.Outcome == agent.Ran }

// watch waits for the alerts of one machine and then explains the result.
func (r *Runner) watch(ctx context.Context, all []*attempt, s *session) {
	var as []*attempt
	for _, a := range all {
		if a.ran() {
			as = append(as, a)
		} else if a.Attempt != nil {
			a.Chain = map[Step]Finding{Ran: {Broken, string(a.Attempt.Outcome) + ": " + a.Attempt.Reason}}
			d := Diagnose(a.Chain)
			a.Diagnosis, a.Note = &d, "nothing was tested"
		}
	}
	if len(as) == 0 {
		return
	}
	rules, ruleErr := map[string]*siem.Rule{}, map[string]error{}
	for _, a := range as {
		if _, ok := rules[a.Rule]; !ok {
			rules[a.Rule], ruleErr[a.Rule] = r.SIEM.Rule(ctx, a.Rule)
		}
	}
	r.notify(as[0].Target, StageWait, "")
	delivered, deliveryErr, alertErr := r.poll(ctx, as, rules)

	r.Log("%s: explaining the results", as[0].Target)
	r.notify(as[0].Target, StageExplain, "")
	var tokens []string
	for _, a := range as {
		tokens = append(tokens, a.token)
	}
	events, eventErr := r.SIEM.Events(ctx, tokens)
	logErr := error(siem.ErrCannot)
	var logs map[string]agent.Found
	if s.hello.HostLog != "" {
		var reply agent.Reply
		reply, logErr = s.ask(ctx, 0, agent.Request{Search: tokens})
		logs = reply.Search
	}
	for _, a := range as {
		a.events, a.log = events[a.token], logs[a.token].Lines
		a.Programs = programs(a.log)
		a.Chain = map[Step]Finding{
			Ran:       ranFinding(a.Attempt),
			Recorded:  seen(len(a.log), logErr, "in the machine's own log"),
			Shipped:   seen(len(a.events), eventErr, "in the SIEM"),
			Delivered: seen(delivered[a.token], deliveryErr, "at the end of the line"),
		}
		r.explain(ctx, a, rules[a.Rule], ruleErr[a.Rule], alertErr, s.ahead)
		if a.Status == StatusDetected && r.Suite.Delivery != nil && deliveryErr != nil {
			a.Status, a.Diagnosis.Verdict = StatusInconclusive, Inconclusive
			a.Note = "the alert came, but it is not known whether it was delivered: " + deliveryErr.Error()
		}
	}
	r.judgeLookalikes(as)
	r.suggest(ctx, as, rules)
}

// suggestTime limits the search for a fix of one missed test.
const suggestTime = 2 * time.Minute

// suggest looks for a change of the rule after each miss that is its fault.
func (r *Runner) suggest(ctx context.Context, as []*attempt, rules map[string]*siem.Rule) {
	for _, a := range as {
		rule := rules[a.Rule]
		if a.Status != StatusMissed || a.Lookalike || rule == nil {
			continue
		}
		switch a.Diagnosis.Cause {
		case OnTime:
			if f, ok := lookback(a, rule); ok {
				a.Fixes = []siem.Fix{f}
			}
			continue
		case Parsed, RuleReady, Matched:
		default:
			continue
		}
		fixer, ok := r.SIEM.(siem.Fixer)
		if !ok {
			continue
		}
		var others []siem.Named
		for _, b := range as {
			if b.Lookalike && b.Drill == a.Drill && b.ran() {
				others = append(others, siem.Named{Name: b.Variant, Attempt: b.forRule()})
			}
		}
		ctx, cancel := context.WithTimeout(ctx, suggestTime)
		fixes, err := fixer.Fix(ctx, rule, a.forRule(), others)
		cancel()
		a.Fixes = fixes
		if err != nil {
			r.Log("%s: no change of the rule could be worked out for %s: %v", a.Target, a.Drill, err)
		}
	}
}

func (a *attempt) forRule() siem.Attempt {
	return siem.Attempt{Token: a.token, Started: a.Attempt.Started, Events: a.events, HostLog: a.log}
}

// lookback proposes a longer look back for a rule that events reach too late.
func lookback(a *attempt, rule *siem.Rule) (siem.Fix, bool) {
	var late time.Duration
	for _, e := range a.events {
		if l, ok := e.Late(); ok {
			late = max(late, l)
		}
	}
	if rule.Lookback == 0 || late <= rule.Lookback {
		return siem.Fix{}, false
	}
	minutes := func(d time.Duration) string { return fmt.Sprintf("now-%dm", int(math.Ceil(d.Minutes()))) }
	return siem.Fix{Title: "Let the rule look back further, because the events arrive late.", Before: "from: " + minutes(rule.Lookback), After: "from: " + minutes(late+rule.Lookback),
		Note: "This is calculated from the delay of this one test. It is better to find out why the events are late"}, true
}

func ranFinding(r *agent.Result) Finding {
	if r.Exit != 0 {
		return Finding{OK, fmt.Sprintf("it ended with code %d, so a part of it may not have worked", r.Exit)}
	}
	return Finding{State: OK}
}

// The program in an event of Linux audit, and in Sysmon's event 1.
var (
	auditExe  = regexp.MustCompile(`type=SYSCALL .*\bexe="([^"]+)"`)
	sysmonExe = regexp.MustCompile(`<EventID>1</EventID>.*<Data Name='Image'>([^<]+)</Data>`)
)

func programs(log []string) []string {
	var out []string
	for _, l := range log {
		for _, re := range []*regexp.Regexp{auditExe, sysmonExe} {
			if m := re.FindStringSubmatch(l); m != nil && !slices.Contains(out, m[1]) {
				out = append(out, m[1])
			}
		}
	}
	return out
}

func seen(n int, err error, where string) Finding {
	switch {
	case err != nil:
		return Finding{Unknown, err.Error()}
	case n == 0:
		return Finding{Broken, "nothing " + where}
	}
	return Finding{OK, fmt.Sprintf("%d %s", n, where)}
}

// poll reads alerts until all expected ones are there or the time is over.
// Look-alikes always need the full time: an alert could still come. If the suite
// names a place of delivery, the alerts must arrive there in the same time.
func (r *Runner) poll(ctx context.Context, as []*attempt, rules map[string]*siem.Rule) (delivered map[string]int, deliveryErr, err error) {
	end := time.Now().Add(time.Duration(r.Suite.Wait))
	delivered, deliveryErr = map[string]int{}, siem.ErrCannot
	var tokens []string
	for _, a := range as {
		tokens = append(tokens, a.token)
	}
	for {
		waiting := false
		var got map[string][]siem.Alert
		got, err = r.SIEM.Alerts(ctx, tokens)
		for _, a := range as {
			// A log can be rotated during the wait. What was seen stays seen, also
			// if another alert could not be read.
			if len(got[a.token]) >= len(a.alerts) {
				a.alerts = got[a.token]
			}
		}
		if err != nil {
			r.Log("alerts could not be read, trying again: %v", err)
		}
		if r.Suite.Delivery != nil {
			var lines map[string][]map[string]any
			lines, deliveryErr = r.Suite.Delivery.Find(ctx, tokens)
			for t, l := range lines {
				delivered[t] = max(delivered[t], len(l))
			}
		}
		for _, a := range as {
			if a.Lookalike || a.alert(rules[a.Rule]) == nil || (r.Suite.Delivery != nil && delivered[a.token] == 0) {
				waiting = true
			}
		}
		left := time.Until(end)
		if !waiting || left <= 0 || ctx.Err() != nil {
			return delivered, deliveryErr, errors.Join(err, ctx.Err())
		}
		select {
		case <-ctx.Done():
		case <-time.After(min(r.Poll, left)):
		}
	}
}

func (a *attempt) alert(r *siem.Rule) *siem.Alert {
	for i := range a.alerts {
		if r != nil && r.Is(a.alerts[i]) {
			return &a.alerts[i]
		}
	}
	return nil
}

func (r *Runner) explain(ctx context.Context, a *attempt, rule *siem.Rule, ruleErr, alertErr error, ahead time.Duration) {
	c := a.Chain
	c[RuleReady] = ready(rule, ruleErr)
	c[OnTime] = onTime(a, rule, ahead)

	al := a.alert(rule)
	switch {
	case al != nil:
		c[Alerted] = Finding{State: OK}
		if !al.Time.IsZero() {
			// Both times are put on the clock of this machine. The SIEM's clock
			// is taken as right.
			sec := al.Time.Sub(a.Attempt.Started.Add(-ahead)).Seconds()
			a.Seconds = &sec
		}
	case alertErr != nil:
		c[Alerted] = Finding{Unknown, alertErr.Error()}
	case rule != nil && rule.Untraceable != "":
		c[Alerted] = Finding{Unknown, rule.Untraceable}
	case ruleErr != nil && !errors.Is(ruleErr, siem.ErrNoRule) && !errors.Is(ruleErr, siem.ErrCannot):
		c[Alerted] = Finding{Unknown, "the rule could not be read: " + ruleErr.Error()}
	default:
		f := Finding{Broken, "no alert of this rule within " + time.Duration(r.Suite.Wait).String()}
		var others []string
		for _, x := range a.alerts {
			if !slices.Contains(others, x.RuleName) {
				others = append(others, x.RuleName)
			}
		}
		if len(others) > 0 {
			f.Detail += ". Other rules raised one: " + strings.Join(others, ", ")
		}
		c[Alerted] = f
	}
	if al == nil && rule != nil && !a.Lookalike {
		r.match(ctx, a, rule)
	}
	d := Diagnose(c)
	a.Diagnosis = &d
	a.Status = map[Verdict]Status{Detected: StatusDetected, Missed: StatusMissed}[d.Verdict]
	if a.Status == "" {
		a.Status = StatusInconclusive
	}
}

func ready(rule *siem.Rule, err error) Finding {
	switch {
	case errors.Is(err, siem.ErrNoRule):
		return Finding{Broken, "there is no such rule"}
	case err != nil:
		return Finding{Unknown, err.Error()}
	case !rule.Enabled:
		return Finding{Broken, "the rule is switched off"}
	case rule.Problem != "":
		return Finding{Broken, rule.Problem}
	}
	return Finding{OK, rule.Warning}
}

func onTime(a *attempt, rule *siem.Rule, ahead time.Duration) Finding {
	f := Finding{State: Unknown}
	if len(a.events) > 0 && rule != nil && rule.Lookback == 0 && !rule.LookbackUnknown {
		f = Finding{OK, "the rule reads events as they arrive"}
	}
	for _, e := range a.events {
		if e.Time.IsZero() {
			continue
		}
		f.State = OK
		started := a.Attempt.Started.Add(-ahead)
		if off := e.Time.Sub(started); off.Abs() > maxSkew+time.Duration(a.Attempt.Took) {
			return Finding{Broken, fmt.Sprintf("the event says %s, but the command ran at %s. A clock or a time zone is wrong",
				e.Time.UTC().Format(time.DateTime), started.UTC().Format(time.DateTime))}
		}
		if late, ok := e.Late(); ok && rule != nil && rule.Lookback > 0 && late > rule.Lookback {
			return Finding{Broken, fmt.Sprintf("the event arrived after %s, and the rule only looks back %s", late.Round(time.Second), rule.Lookback)}
		}
	}
	return f
}

// match asks the SIEM whether the rule would fire for the event.
func (r *Runner) match(ctx context.Context, a *attempt, rule *siem.Rule) {
	m, err := r.SIEM.Match(ctx, rule, a.forRule())
	switch {
	case err != nil:
		a.Chain[Matched] = Finding{Unknown, err.Error()}
	case m.OK:
		a.Chain[Parsed] = Finding{State: OK}
		a.Chain[Matched] = Finding{OK, "the rule matches when the SIEM is asked to test it"}
	default:
		detail := m.Detail
		if rule.Warning != "" {
			detail += ". The rule warns: " + rule.Warning
		}
		a.Chain[Matched] = Finding{Broken, detail}
		a.Chain[Parsed] = Finding{State: OK}
		if len(m.MissingFields) > 0 {
			a.Chain[Parsed] = Finding{Broken, "the rule needs " + strings.Join(m.MissingFields, ", ") + ", which the event does not have"}
		}
	}
}

// judgeLookalikes turns "no alert" into "quiet", but only if the event of the
// look-alike could have been seen at all, and only if the rule is known to work:
// the SIEM says that it is ready, or it noticed an attack in this run.
func (r *Runner) judgeLookalikes(as []*attempt) {
	for _, a := range as {
		if !a.Lookalike {
			continue
		}
		f := a.Chain[Alerted]
		a.Diagnosis = nil
		noticed := slices.ContainsFunc(as, func(b *attempt) bool { return b.Rule == a.Rule && b.Status == StatusDetected })
		c := a.Chain
		arrived := c[Shipped].State == OK || (c[Shipped].State == Unknown && c[Recorded].State != Broken && noticed)
		ready := c[RuleReady].State == OK || (c[RuleReady].State == Unknown && noticed)
		switch {
		case f.State == OK:
			a.Status = StatusFalseAlarm
		case f.State == Broken && arrived && ready && c[OnTime].State != Broken:
			a.Status = StatusQuiet
			a.Chain[Alerted] = Finding{OK, "no alert, as it should be"}
		default:
			a.Status, a.Note = StatusInconclusive, "no alert, but it is not proven that one could have come"
		}
	}
}

func (r *Runner) gap(res *Result) {
	if res.Status != StatusMissed && res.Status != StatusFalseAlarm {
		return
	}
	res.KnownGap = r.knownGap(res.Drill, res.Variant, res.Lookalike)
}

func (r *Runner) knownGap(drill, variant string, lookalike bool) (reason string) {
	for _, g := range r.Suite.KnownGaps {
		// A gap for the whole drill accepts missed attacks. A false alarm is
		// another fault, so its look-alike must be named.
		all := g.Variant == "" && !lookalike
		if g.Drill == drill && (all || g.Variant == variant) && time.Now().Before(g.Until.AddDate(0, 0, 1)) {
			reason = g.Reason
		}
	}
	return reason
}

// Exit codes. The most serious one wins.
const (
	ExitOK           = 0
	ExitGaps         = 1
	ExitUsage        = 2
	ExitInconclusive = 3
	ExitCleanup      = 4
)

// ExitCode sums up a report.
func (rep *Report) ExitCode() int {
	code := ExitOK
	if len(rep.Results) == 0 {
		code = ExitInconclusive
	}
	for _, r := range rep.Results {
		if r.Attempt != nil && !r.Attempt.Cleanup.OK {
			return ExitCleanup
		}
		switch {
		case r.Status == StatusInconclusive:
			code = max(code, ExitInconclusive)
		case (r.Status == StatusMissed || r.Status == StatusFalseAlarm) && r.KnownGap == "":
			if code == ExitOK {
				code = ExitGaps
			}
		}
	}
	return code
}
