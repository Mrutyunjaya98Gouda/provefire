package ui

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/atomic"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/daily"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/history"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/report"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/scope"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/siem"
)

type app struct {
	ctx    context.Context
	quit   func()
	o      Options
	store  store
	source string // where the known tests are fetched from
	now    func() time.Time
	poll   time.Duration

	// mu protects the files and the fields below it.
	mu        sync.Mutex
	secret    held
	ruleNames map[string]string
	summaries map[string]string
	reports   map[string]*check.Report // finished runs never change
	run       *run
	lastError string
	work      sync.WaitGroup
}

// held is a password or key. It belongs to one address and is never sent to
// another one.
type held struct{ value, address string }

// run is a check that is going on.
type run struct {
	watch       bool // it looks for blind spots
	cancel      context.CancelFunc
	stopping    bool
	targets     []string
	now         check.Progress
	since       time.Time // when this stage began
	done, total int
}

func newApp(ctx context.Context, quit func(), o Options) *app {
	return &app{ctx: ctx, quit: quit, o: o, store: store{o.Suite}, source: atomic.Source, now: time.Now, poll: 5 * time.Second,
		ruleNames: map[string]string{}, summaries: map[string]string{}, reports: map[string]*check.Report{}}
}

// wait returns when a check has cleaned up.
func (a *app) wait() { a.work.Wait() }

type nothing struct{}

func (a *app) routes() http.Handler {
	m := http.NewServeMux()
	m.Handle("/", static(false))
	m.Handle("/demo/", http.StripPrefix("/demo", static(true)))
	m.Handle("GET /api/state", answer(a.state))
	m.Handle("GET /api/run", answer(a.progress))
	m.HandleFunc("GET /api/runs/{name}", a.result)
	m.HandleFunc("GET /api/blind-spots/{name}", a.watched)
	m.Handle("GET /api/history", answer(a.past))
	m.Handle("GET /api/coverage", answer(a.coverage))
	m.Handle("GET /api/daily", answer(a.daily))
	m.Handle("POST /api/daily", answer(a.setDaily))
	m.Handle("POST /api/daily/off", answer(a.dailyOff))
	m.Handle("POST /api/daily/try", answer(a.tryMessage))
	m.Handle("POST /api/blind-spots", answer(a.startWatch))
	m.Handle("POST /api/run", answer(a.start))
	m.Handle("POST /api/stop", answer(a.stop))
	m.Handle("POST /api/approve", answer(a.approve))
	m.Handle("POST /api/revoke", answer(a.revoke))
	m.Handle("POST /api/rules", answer(a.rules))
	m.Handle("POST /api/rule", answer(a.rule))
	m.Handle("POST /api/pack", answer(a.pack))
	m.Handle("POST /api/secret", answer(a.setSecret))
	m.Handle("POST /api/connect", answer(a.connect))
	m.Handle("POST /api/machine", answer(a.machine))
	m.Handle("POST /api/setup", answer(a.setup))
	m.Handle("POST /api/quit", answer(func(context.Context, nothing) (any, error) {
		// The answer goes out first.
		time.AfterFunc(200*time.Millisecond, a.quit)
		return nothing{}, nil
	}))
	return m
}

// ---- state ------------------------------------------------------------------

type stateJSON struct {
	Version     string         `json:"version"`
	Folder      string         `json:"folder"`
	Problem     string         `json:"problem"`
	Ready       bool           `json:"ready"`
	Local       bool           `json:"local"`
	Plan        string         `json:"plan"`
	WaitSeconds float64        `json:"wait_seconds"`
	Packs       []packJSON     `json:"packs"`
	System      systemJSON     `json:"system"`
	Machines    []machineJSON  `json:"machines"`
	Permission  permissionJSON `json:"permission"`
	Tests       []testJSON     `json:"tests"`
	Runs        []runJSON      `json:"runs"`
	Setup       Setup          `json:"setup"`
	Watches     []runJSON      `json:"watches"` // earlier looks for blind spots
	Activities  []activityJSON `json:"activities"`
}

type systemJSON struct {
	Goes        []string `json:"goes"` // the addresses that get the secret
	Kind        string   `json:"kind"`
	NeedsSecret bool     `json:"needs_secret"`
	HasSecret   bool     `json:"has_secret"`
	SecretName  string   `json:"secret_name"`
}

type machineJSON struct {
	Name   string `json:"name"`
	System string `json:"system"`
}

// packJSON is a group of known tests that can be fetched.
type packJSON struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	About   string `json:"about"`
	System  string `json:"system"`
	Tried   bool   `json:"tried"`
	Total   int    `json:"total"`
	Missing int    `json:"missing"`
	Fits    bool   `json:"fits"` // a computer in the setup has this system
}

type hostJSON struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

type permissionJSON struct {
	Owner      string     `json:"owner"`
	ApprovedBy string     `json:"approved_by"`
	From       string     `json:"from"`
	Until      string     `json:"until"`
	Days       int        `json:"days"`
	State      string     `json:"state"`
	Hosts      []hostJSON `json:"hosts"`
}

type testJSON struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	About      string   `json:"about"`
	Command    string   `json:"command"`
	Extra      []string `json:"extra"`
	Risk       string   `json:"risk"`
	Safe       string   `json:"safe"`
	Why        string   `json:"why"`
	SHA256     string   `json:"sha256"`
	State      string   `json:"state"`
	Reason     string   `json:"reason"`
	Rule       string   `json:"rule"`
	RuleName   string   `json:"rule_name"`
	Techniques []string `json:"techniques"`
	System     string   `json:"system"`
	Machines   []string `json:"machines"` // where it would run
}

type runJSON struct {
	Name    string `json:"name"`
	Started string `json:"started"`
	Summary string `json:"summary"`
}

const maxRuns = 30

func (a *app) state(context.Context, nothing) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := stateJSON{Version: a.o.Version, Folder: a.store.dir(), Local: a.o.Local, Machines: []machineJSON{}, Packs: []packJSON{}, Tests: []testJSON{}, Runs: []runJSON{}, Watches: []runJSON{}, Activities: []activityJSON{}}
	f, err := a.store.load()
	if errors.Is(err, errNoSetup) {
		return st, nil
	}
	if err != nil {
		st.Problem = err.Error()
		return st, nil
	}
	st.Ready, st.Plan, st.WaitSeconds = true, f.plan, time.Duration(f.suite.Wait).Seconds()
	st.System = a.system(f.suite)
	for _, t := range f.suite.Targets {
		st.Machines = append(st.Machines, machineJSON{t.Name, t.OS()})
	}
	st.Permission = a.permission(f.scope)
	for _, d := range f.drills {
		st.Tests = append(st.Tests, a.test(f, d))
	}
	slices.SortStableFunc(st.Tests, func(x, y testJSON) int { return strings.Compare(x.Title, y.Title) })
	for _, p := range atomic.Packs {
		x := packJSON{ID: p.ID, Title: p.Title, About: p.About, System: p.System, Tried: p.Tried, Total: len(p.Tests), Fits: slices.Contains(history.Systems(f.suite), p.System)}
		for _, b := range p.Tests {
			if !f.has(b.SHA256) {
				x.Missing++
			}
		}
		st.Packs = append(st.Packs, x)
	}
	st.Setup = readSetup(f)
	found, err := a.store.history().Names()
	if err != nil {
		st.Problem = err.Error()
		return st, nil
	}
	for _, n := range found[:min(len(found), maxRuns)] {
		if _, ok := a.summaries[n]; !ok {
			// A result that cannot be read stays in the list. Without it, an older
			// one would look like the newest.
			if rep, err := a.report(n); err != nil {
				a.summaries[n] = "This result cannot be read"
			} else {
				c := report.Counts(rep)
				// A status that this version does not know is no answer either.
				open := len(rep.Results) - c[check.StatusDetected] - c[check.StatusMissed] - c[check.StatusQuiet] - c[check.StatusFalseAlarm]
				a.summaries[n] = fmt.Sprintf("%d went off, %d did not, %d without a clear answer", c[check.StatusDetected], c[check.StatusMissed], open)
				if w := c[check.StatusFalseAlarm]; w > 0 {
					a.summaries[n] += fmt.Sprintf(", %d by mistake", w)
				}
			}
		}
		st.Runs = append(st.Runs, runJSON{n, history.Time(n).Format(time.RFC3339), a.summaries[n]})
	}
	st.Activities = activities(f.suite, f.scope)
	if st.Watches, err = a.watches(); err != nil {
		st.Problem = err.Error()
	}
	return st, nil
}

// getenv offers the secret that was typed into the page under the name that the
// suite uses, but only for the address that it was typed for. Then come the
// environment and what the person let ProveFire keep.
func (a *app) getenv(s *check.Suite, h held) func(string) string {
	need := s.Secret()
	kept := daily.Getenv(a.store.dir(), s, a.o.Getenv)
	return func(k string) string {
		if k == need.Name && h.value != "" && h.address == need.Address {
			return h.value
		}
		return kept(k)
	}
}

func (a *app) system(s *check.Suite) systemJSON {
	need := s.Secret()
	name, kind := need.Name, need.Kind
	out := systemJSON{Kind: "files", SecretName: kind, NeedsSecret: name != ""}
	switch {
	case s.SIEM.Elastic != nil:
		out.Kind = "elastic"
	case s.SIEM.Wazuh != nil:
		out.Kind = "wazuh"
	case s.SIEM.Splunk != nil:
		out.Kind = "splunk"
	case s.SIEM.Sentinel != nil:
		out.Kind = "sentinel"
	}
	switch {
	case name == "":
	case s.SIEM.Elastic != nil:
		out.Goes = []string{s.SIEM.Elastic.Elasticsearch, s.SIEM.Elastic.Kibana}
	case s.SIEM.Wazuh != nil:
		out.Goes = []string{s.SIEM.Wazuh.API}
	case s.SIEM.Splunk != nil:
		out.Goes = []string{s.SIEM.Splunk.URL}
	case s.SIEM.Sentinel != nil:
		out.Goes = []string{siem.SentinelLogin}
	}
	out.Goes = slices.Compact(out.Goes)
	out.HasSecret = name != "" && a.getenv(s, a.secret)(name) != ""
	return out
}

func (a *app) permission(s *scope.Scope) permissionJSON {
	p := permissionJSON{Owner: s.Owner, ApprovedBy: s.ApprovedBy, From: s.Approved.Format(time.DateOnly), Until: s.Expires.Format(time.DateOnly), State: "active", Hosts: []hostJSON{}}
	for _, h := range s.Hosts {
		p.Hosts = append(p.Hosts, hostJSON{h.Hostname, h.MachineID})
	}
	now := a.now()
	end := s.Expires.AddDate(0, 0, 1)
	p.Days = max(0, int(end.Sub(now).Hours()/24))
	if now.Before(s.Approved.Time) {
		p.State = "not-yet"
	} else if !now.Before(end) {
		p.State = "ended"
	}
	return p
}

func (a *app) test(f *files, d *drill.Drill) testJSON {
	t := testJSON{ID: d.ID, Title: clean(d.Name), About: clean(d.Why), Risk: d.Risk, Safe: clean(d.Safe), Why: clean(d.Why), SHA256: d.Digest, Techniques: d.Techniques, System: d.System(), Extra: []string{}, Machines: []string{}}
	if title, about, ok := atomic.Describe(d); ok {
		t.Title, t.About = title, about
	}
	t.Command, t.Extra = describe(d)
	t.State, t.Reason = approval(f.scope, d)
	var rules, names []string
	for _, c := range f.suite.Checks {
		if c.Drill != d.ID {
			continue
		}
		rules, names = append(rules, clean(c.Rule)), append(names, cmp.Or(a.ruleNames[c.Rule], clean(c.Rule)))
		for _, m := range f.suite.Targets {
			if c.Applies(m, d) && !slices.Contains(t.Machines, m.Name) {
				t.Machines = append(t.Machines, m.Name)
			}
		}
	}
	t.Rule, t.RuleName = strings.Join(rules, ", "), strings.Join(names, ", ")
	return t
}

// approval asks the scope, as each run does, and explains a no.
func approval(s *scope.Scope, d *drill.Drill) (state, reason string) {
	err := s.AllowDrill(d)
	if err == nil {
		return "approved", ""
	}
	with := *s
	with.Drills = append(slices.Clone(s.Drills), scope.Pin{ID: d.ID, SHA256: d.Digest})
	if err := with.AllowDrill(d); err != nil {
		return "blocked", err.Error()
	}
	if slices.ContainsFunc(s.Drills, func(p scope.Pin) bool { return p.ID == d.ID }) {
		return "changed", ""
	}
	return "waiting", ""
}

// clean replaces characters that a person cannot see, for example those that
// turn the direction of the text and so hide a part of a command.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' {
			return r
		}
		if r == '\t' {
			return ' '
		}
		if report.Hidden(r) {
			return '\uFFFD'
		}
		return r
	}, s)
}

// describe shows everything that a drill does.
func describe(d *drill.Drill) (command string, extra []string) {
	var b strings.Builder
	extra = []string{}
	all := slices.Concat(d.Attack, d.Lookalike)
	for i, v := range all {
		if len(all) > 1 {
			if i > 0 {
				b.WriteString("\n\n")
			}
			if i < len(d.Attack) {
				fmt.Fprintf(&b, "# Version %s\n", clean(v.ID))
			} else {
				fmt.Fprintf(&b, "# Everyday action %s, which must not raise the alarm\n", clean(v.ID))
			}
		}
		b.WriteString(clean(show(v.Run)))
		say := func(format string, x any) { extra = append(extra, clean(v.ID)+": "+clean(fmt.Sprintf(format, x))) }
		for _, p := range v.Prepare {
			say("before it starts, ProveFire does %q", p)
		}
		for _, e := range v.Env {
			say("it runs with the setting %q", e)
		}
		for _, c := range v.Creates {
			say("it creates %q, which is removed afterwards", c)
		}
	}
	if strange := foreign(b.String() + strings.Join(extra, "")); len(strange) > 0 {
		extra = append(extra, "Careful: it contains characters outside the English alphabet, which can look like others: "+strings.Join(strange, ", "))
	}
	return b.String(), extra
}

// foreign names each character that is not plain ASCII.
func foreign(s string) []string {
	var out []string
	for _, r := range s {
		if x := fmt.Sprintf("%c (%U)", r, r); r >= 0x80 && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// show writes a command in a form that cannot be misread: a shell script as it
// is, anything else with quotes where they matter.
func show(run []string) string {
	if len(run) == 3 && run[1] == "-c" && !strings.ContainsAny(run[0], " \n") {
		return run[0] + " -c\n" + strings.TrimSpace(run[2])
	}
	out := make([]string, len(run))
	for i, x := range run {
		out[i] = x
		if x == "" || strings.ContainsFunc(x, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune("\"'\\`$&|;<>()*?[]{}#~!", r) }) {
			out[i] = fmt.Sprintf("%q", x)
		}
	}
	return strings.Join(out, " ")
}

// ---- tests ------------------------------------------------------------------

// change runs work that writes the settings, one at a time and never during a
// check.
func (a *app) change(work func(*files) error) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.run != nil {
		return nil, userError{http.StatusConflict, "A check is running. Wait for its end or stop it first."}
	}
	f, err := a.store.load()
	if err != nil {
		return nil, err
	}
	return nothing{}, work(f)
}

type approveIn struct {
	Test   string `json:"test"`
	SHA256 string `json:"sha256"`
}

func (a *app) approve(_ context.Context, in approveIn) (any, error) {
	return a.change(func(f *files) error { return a.store.approve(f, in.Test, in.SHA256) })
}

type testIn struct {
	Test string `json:"test"`
}

func (a *app) revoke(_ context.Context, in testIn) (any, error) {
	return a.change(func(f *files) error { return a.store.revoke(f, in.Test) })
}

type ruleIn struct {
	Test string `json:"test"`
	Rule string `json:"rule"`
}

func (a *app) rule(_ context.Context, in ruleIn) (any, error) {
	return a.change(func(f *files) error { return a.store.choose(f, in.Test, in.Rule) })
}

type rulesIn struct {
	Test   string `json:"test"`
	Search string `json:"search"`
}

func (a *app) rules(ctx context.Context, in rulesIn) (any, error) {
	a.mu.Lock()
	f, err := a.store.load()
	h := a.secret
	a.mu.Unlock()
	if err != nil {
		return nil, err
	}
	d, err := f.drill(in.Test)
	if err != nil {
		return nil, err
	}
	system, err := f.suite.Connect(a.getenv(f.suite, h))
	if err != nil {
		return nil, plain(err)
	}
	l, ok := system.(siem.RuleLister)
	if !ok {
		return nil, errors.New("this alarm system does not show its rules. Write the rule into the suite file")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	list, err := l.Rules(ctx, d.Techniques, strings.TrimSpace(in.Search))
	if err != nil {
		return nil, plain(err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := range list {
		list[i].Name = clean(list[i].Name)
		a.ruleNames[list[i].Ref] = list[i].Name
	}
	return map[string]any{"rules": append([]siem.Listed{}, list...)}, nil
}

type packIn struct {
	Pack string `json:"pack"`
}

// pack fetches the tests of one group that are not there yet. It approves none.
func (a *app) pack(ctx context.Context, in packIn) (any, error) {
	p, ok := atomic.FindPack(in.Pack)
	if !ok {
		return nil, errors.New("there is no such group of tests")
	}
	added := 0
	_, err := a.change(func(f *files) error {
		folder := a.store.drills()
		if err := os.MkdirAll(folder, 0o700); err != nil {
			return err
		}
		for _, b := range p.Tests {
			if f.has(b.SHA256) {
				continue
			}
			id, data, err := b.Fetch(ctx, a.source)
			if err != nil {
				return fmt.Errorf("%q could not be fetched: %w", b.Title, err)
			}
			p := filepath.Join(folder, id+".yaml")
			// A file with this name was changed by somebody. It is not replaced.
			if _, err := os.Lstat(p); err == nil {
				continue
			}
			if err := replace(p, data); err != nil {
				return err
			}
			added++
		}
		if slices.ContainsFunc(f.suite.Drills, func(p string) bool { return filepath.Clean(p) == filepath.Clean(folder) }) {
			return nil
		}
		return a.store.addFolder(f, "drills")
	})
	return map[string]int{"added": added}, err
}

// ---- checks -----------------------------------------------------------------

type startIn struct {
	Tests []string `json:"tests"`
	// Plan is what the person has seen. If the files are different now, nothing
	// starts.
	Plan string `json:"plan"`
}

func (a *app) start(_ context.Context, in startIn) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.run != nil {
		return nil, userError{http.StatusConflict, "A check is already running."}
	}
	if a.ctx.Err() != nil {
		return nil, errors.New("ProveFire is closing")
	}
	f, err := a.store.load()
	if err != nil {
		return nil, err
	}
	if in.Plan != f.plan {
		return nil, errChanged
	}
	su := *f.suite
	su.Checks = nil
	for _, id := range in.Tests {
		d, err := f.drill(id)
		if err != nil {
			return nil, err
		}
		if err := f.scope.AllowDrill(d); err != nil {
			return nil, err
		}
		n := len(su.Checks)
		for _, c := range f.suite.Checks {
			if c.Drill == id && !slices.ContainsFunc(su.Checks[:n], func(x check.Check) bool { return x.Drill == id }) {
				su.Checks = append(su.Checks, c)
			}
		}
		if len(su.Checks) == n {
			return nil, fmt.Errorf("the test %q has no alarm yet, or is named twice", id)
		}
	}
	if len(su.Checks) == 0 {
		return nil, errors.New("choose at least one test")
	}
	if p := a.permission(f.scope); p.State != "active" {
		return nil, errors.New("the permission is not valid today")
	}
	system, err := su.Connect(a.getenv(&su, a.secret))
	if err != nil {
		return nil, plain(err)
	}
	ctx, cancel := context.WithCancel(a.ctx)
	now := &run{cancel: cancel}
	for _, t := range su.Targets {
		now.total += 3
		used := false
		for _, c := range su.Checks {
			if d, _ := f.drill(c.Drill); c.Applies(t, d) {
				now.total += len(d.Attack) + len(d.Lookalike)
				used = true
			}
		}
		if used {
			now.targets = append(now.targets, t.Name)
		} else {
			now.total -= 3
		}
	}
	// A machine that none of the chosen tests is for is not contacted.
	su.Targets = slices.DeleteFunc(slices.Clone(su.Targets), func(t check.Target) bool { return !slices.Contains(now.targets, t.Name) })
	r := &check.Runner{Suite: &su, Scope: f.scope, Drills: f.drills, SIEM: system, Self: a.o.Self, Version: a.o.Version, Poll: a.poll,
		Log: func(string, ...any) { /* the page shows Notify instead */ }, Notify: a.follow(now)}
	a.run, a.lastError = now, ""
	a.work.Go(func() {
		defer cancel()
		rep, err := r.Run(ctx)
		if rep == nil {
			a.finish(err, nil)
			return
		}
		a.finish(err, func() error { _, err := a.store.history().Save(rep); return err })
	})
	return nothing{}, nil
}

// follow keeps the progress of a check.
func (a *app) follow(now *run) func(check.Progress) {
	return func(p check.Progress) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if now.now.Stage != "" {
			now.done++
		}
		if p.Stage != now.now.Stage {
			now.since = a.now()
		}
		now.now = p
	}
}

func (a *app) finish(err error, save func() error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if errors.Is(err, context.Canceled) {
		err = errors.New("the check was stopped. Tests without a result do not count as working")
	}
	if save != nil {
		if saveErr := save(); saveErr != nil {
			err = errors.Join(err, fmt.Errorf("the result could not be saved: %w", saveErr))
		}
	}
	if err != nil {
		a.lastError = err.Error()
	}
	a.run = nil
}

func (a *app) stop(context.Context, nothing) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.run != nil {
		a.run.stopping = true
		a.run.cancel()
	}
	return nothing{}, nil
}

type progressJSON struct {
	Running  bool           `json:"running"`
	Stopping bool           `json:"stopping"`
	Watch    bool           `json:"watch"`
	Machine  string         `json:"machine"`
	Stage    check.Stage    `json:"stage"`
	Test     string         `json:"test"`
	Done     int            `json:"done"`
	Total    int            `json:"total"`
	Machines []machineState `json:"machines"`
	Seconds  float64        `json:"seconds"` // since this stage began
	Error    string         `json:"error"`
}

type machineState struct {
	Name  string `json:"name"`
	State string `json:"state"`
}

func (a *app) progress(context.Context, nothing) (any, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.run == nil {
		return progressJSON{Error: a.lastError, Machines: []machineState{}}, nil
	}
	r := a.run
	p := progressJSON{Running: true, Stopping: r.stopping, Watch: r.watch, Machine: cmp.Or(r.now.Target, r.targets[0]), Stage: cmp.Or(r.now.Stage, check.StageConnect), Test: r.now.Drill, Done: r.done, Total: r.total}
	if !r.since.IsZero() {
		p.Seconds = a.now().Sub(r.since).Seconds()
	}
	state := "done"
	for _, t := range r.targets {
		if t == p.Machine {
			p.Machines = append(p.Machines, machineState{t, "now"})
			state = "later"
			continue
		}
		p.Machines = append(p.Machines, machineState{t, state})
	}
	return p, nil
}

func (a *app) result(w http.ResponseWriter, r *http.Request) {
	rep, err := a.store.history().Read(r.PathValue("name"))
	if err != nil {
		refuse(w, http.StatusNotFound, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = report.JSON(w, rep)
}
