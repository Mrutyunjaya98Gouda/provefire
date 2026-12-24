// Package cli is the command line of ProveFire.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/activity"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/atomic"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/daily"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/notify"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/report"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/scope"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/siem"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/ui"
)

const usage = `ProveFire checks whether your security alerts really go off.

  provefire lint PATH...               check drill files and print their sha256
  provefire tests [GROUP FOLDER]       list the known groups of tests, or download one, run nothing
  provefire import-atomic ATOMICS OUT GUID...   make drills from Atomic Red Team, run nothing
  provefire doctor SUITE               check permission, machines, SIEM and rules, run no drill
  provefire plan SUITE                 show every command, run nothing
  provefire run [options] SUITE        run the drills and check the alerts
  provefire blind-spots [options] SUITE   check whether the sensors run and what they do not see
  provefire daily [--message] SUITE    run the drills, keep the result, tell people only about news
  provefire schedule [options] SUITE   start "daily" by itself every day, or show the plan
  provefire ui [SUITE]                 open the interface in the browser, only on this computer
  provefire diff BEFORE.json AFTER.json   compare two runs
  provefire cleanup                    finish the cleanup of a run that was cut off
  provefire agent [options]            started by "run" on the tested machine
  provefire version

Exit codes: 0 as expected, 1 missed alerts, false alarms or blind spots, 2 wrong use,
3 without an answer, 4 a cleanup failed.
`

// Env is what the program gets from the system.
type Env struct {
	Args     []string
	In       io.Reader
	Out, Err io.Writer
	Getenv   func(string) string
	Version  string
	Builtin  []*drill.Drill
	Self     string
	Root     string
}

// Main runs one command and returns the exit code.
func Main(e Env) int {
	if len(e.Args) == 0 && runtime.GOOS == "windows" {
		// A double click on the program gives no arguments.
		e.Args = []string{"ui"}
	}
	if len(e.Args) == 0 {
		fmt.Fprint(e.Err, usage)
		return check.ExitUsage
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	commands := map[string]func(context.Context, []string) (int, error){
		"lint": e.lint, "doctor": e.doctor, "plan": e.plan, "run": e.run, "diff": e.diff, "cleanup": e.cleanup, "agent": e.agent,
		"import-atomic": e.importAtomic, "tests": e.tests, "ui": e.ui, "blind-spots": e.blindSpots, "daily": e.daily, "schedule": e.schedule,
		// Not in the help: it does the harmless work of "blind-spots".
		"activity": func(_ context.Context, args []string) (int, error) {
			if err := activity.Main(args, e.Getenv(agent.TokenEnv)); err != nil {
				return check.ExitUsage, err
			}
			return 0, nil
		},
		"version": func(context.Context, []string) (int, error) {
			_, err := fmt.Fprintln(e.Out, e.Version)
			return 0, err
		},
		"help": func(context.Context, []string) (int, error) {
			_, err := fmt.Fprint(e.Out, usage)
			return 0, err
		},
	}
	name := strings.TrimLeft(e.Args[0], "-")
	f, ok := commands[name]
	if !ok {
		fmt.Fprintf(e.Err, "unknown command %q\n\n%s", e.Args[0], usage)
		return check.ExitUsage
	}
	code, err := f(ctx, e.Args[1:])
	if err != nil {
		fmt.Fprintln(e.Err, "provefire:", err)
		if code == 0 {
			code = check.ExitUsage
		}
	}
	return code
}

func (e Env) flags(name string) *flag.FlagSet {
	f := flag.NewFlagSet("provefire "+name, flag.ContinueOnError)
	f.SetOutput(e.Err)
	return f
}

func (e Env) lint(_ context.Context, args []string) (int, error) {
	if len(args) == 0 {
		return check.ExitUsage, errors.New("lint needs a file or a folder")
	}
	for _, p := range args {
		ds, err := drill.LoadPath(p)
		if err != nil {
			return check.ExitUsage, err
		}
		for _, d := range ds {
			fmt.Fprintf(e.Out, "%s  %s  (%s, %d attack variants, %d look-alikes)\n", d.Digest, d.ID, d.Risk, len(d.Attack), len(d.Lookalike))
		}
	}
	return 0, nil
}

func (e Env) importAtomic(_ context.Context, args []string) (int, error) {
	if len(args) < 3 {
		return check.ExitUsage, errors.New("import-atomic needs the atomics folder, a folder for the drills, and at least one GUID")
	}
	tests, err := atomic.Find(args[0], args[2:])
	if err != nil {
		return check.ExitUsage, err
	}
	code := 0
	for _, t := range tests {
		b, err := t.Drill()
		if err != nil {
			code = check.ExitGaps
			fmt.Fprintf(e.Out, "refused   %s %q: %s\n", t.GUID, t.Name, strings.ReplaceAll(err.Error(), "\n", "; "))
			continue
		}
		d, err := drill.Parse(b)
		if err != nil {
			return check.ExitUsage, err
		}
		p := filepath.Join(args[1], d.ID+".yaml")
		// An existing file may be approved already, so it is never replaced.
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return check.ExitUsage, err
		}
		_, err = f.Write(b)
		if err := errors.Join(err, f.Close()); err != nil {
			return check.ExitUsage, err
		}
		fmt.Fprintf(e.Out, "written   %s\n", p)
	}
	fmt.Fprintln(e.Out, "Nothing ran. Read each file, then add its sha256 from \"provefire lint\" to the scope to approve it.")
	return code, nil
}

// tests lists the groups of known tests, or downloads one of them.
func (e Env) tests(ctx context.Context, args []string) (int, error) {
	if len(args) == 0 {
		for _, p := range atomic.Packs {
			note := ""
			if !p.Tried {
				note = " Not tried in the lab of ProveFire yet."
			}
			fmt.Fprintf(e.Out, "%-20s %2d tests for %s. %s%s\n", p.ID, len(p.Tests), p.System, p.About, note)
		}
		return 0, nil
	}
	if len(args) != 2 {
		return check.ExitUsage, errors.New("tests needs a group and a folder, or nothing to see the groups")
	}
	p, ok := atomic.FindPack(args[0])
	if !ok {
		return check.ExitUsage, fmt.Errorf("there is no group %q", args[0])
	}
	if err := os.MkdirAll(args[1], 0o700); err != nil {
		return check.ExitUsage, err
	}
	for _, b := range p.Tests {
		id, data, err := b.Fetch(ctx, atomic.Source)
		if err != nil {
			return check.ExitInconclusive, fmt.Errorf("%q could not be fetched: %w", b.Title, err)
		}
		path := filepath.Join(args[1], id+".yaml")
		if _, err := os.Lstat(path); err == nil {
			fmt.Fprintf(e.Out, "is there  %s\n", path)
			continue
		}
		if err := report.WriteFile(path, func(w io.Writer) error { _, err := w.Write(data); return err }); err != nil {
			return check.ExitInconclusive, err
		}
		fmt.Fprintf(e.Out, "written   %s  sha256 %s\n", path, b.SHA256)
	}
	fmt.Fprintln(e.Out, "Nothing ran. Read each file, then add its sha256 to the scope to approve it.")
	return 0, nil
}

func (e Env) load(path string) (*check.Runner, error) { return e.open(path, false) }

// open reads the settings. A draft may lack checks.
func (e Env) open(path string, draft bool) (*check.Runner, error) {
	s, _, err := check.ReadSuite(path, draft)
	if err != nil {
		return nil, err
	}
	sc, err := scope.Load(s.Scope)
	if err != nil {
		return nil, err
	}
	drills := append([]*drill.Drill(nil), e.Builtin...)
	seen := map[string]bool{}
	for _, d := range drills {
		seen[d.ID] = true
	}
	for _, p := range s.Drills {
		ds, err := drill.LoadPath(p)
		if err != nil {
			return nil, err
		}
		for _, d := range ds {
			if seen[d.ID] {
				return nil, fmt.Errorf("%s: drill id %q is already taken", p, d.ID)
			}
			seen[d.ID] = true
			drills = append(drills, d)
		}
	}
	system, err := s.Connect(daily.Getenv(filepath.Dir(path), s, e.Getenv))
	if err != nil {
		return nil, err
	}
	return &check.Runner{Suite: s, Scope: sc, Drills: drills, SIEM: system, Self: []string{e.Self, "agent"},
		Version: e.Version, Poll: 5 * time.Second, Log: func(f string, a ...any) { fmt.Fprintf(e.Err, f+"\n", a...) }}, nil
}

func one(args []string, what string) (string, error) {
	if len(args) != 1 {
		return "", fmt.Errorf("expected exactly one %s", what)
	}
	return args[0], nil
}

func (e Env) plan(_ context.Context, args []string) (int, error) {
	p, err := one(args, "suite file")
	if err != nil {
		return check.ExitUsage, err
	}
	r, err := e.load(p)
	if err != nil {
		return check.ExitUsage, err
	}
	if err := r.CheckDrills(); err != nil {
		return check.ExitUsage, err
	}
	for _, c := range r.Suite.Checks {
		for _, d := range r.Drills {
			if d.ID == c.Drill {
				var on []string
				for _, t := range r.Suite.Targets {
					if c.Applies(t, d) {
						on = append(on, t.Name)
					}
				}
				fmt.Fprintf(e.Out, "%s, on %s, expecting rule %s\n  risk: %s\n  why it is safe: %s\n", report.Clean(d.Name),
					strings.Join(on, ", "), report.Clean(c.Rule), d.Risk, report.Clean(d.Safe))
				e.planVariants("attack", d.Attack)
				e.planVariants("look-alike", d.Lookalike)
			}
		}
	}
	return 0, nil
}

func (e Env) planVariants(kind string, vs []drill.Variant) {
	for _, v := range vs {
		fmt.Fprintf(e.Out, "  %-10s %s: %s\n", kind, v.ID, quoted(v.Run))
		for _, x := range v.Prepare {
			fmt.Fprintf(e.Out, "             first: %s\n", quoted(x))
		}
		for _, x := range v.Env {
			fmt.Fprintf(e.Out, "             with %s\n", quoted(x))
		}
		for _, x := range v.Creates {
			fmt.Fprintf(e.Out, "             creates and removes %s\n", quoted(x))
		}
	}
}

// quoted shows words with their limits, and nothing that hides.
func quoted(x any) string { return report.Clean(fmt.Sprintf("%q", x)) }

func (e Env) doctor(ctx context.Context, args []string) (int, error) {
	p, err := one(args, "suite file")
	if err != nil {
		return check.ExitUsage, err
	}
	r, err := e.load(p)
	if err != nil {
		return check.ExitUsage, err
	}
	code := 0
	say := func(ok bool, format string, a ...any) {
		word := "ok      "
		if !ok {
			word, code = "PROBLEM ", check.ExitInconclusive
		}
		fmt.Fprintf(e.Out, word+format+"\n", a...)
	}
	if err := r.CheckDrills(); err != nil {
		say(false, "drills: %v", err)
	} else {
		say(true, "all drills are approved")
	}
	for _, t := range r.Suite.Targets {
		if err := r.Reach(ctx, t); err != nil {
			say(false, "machine %s: %v", t.Name, err)
		} else {
			say(true, "machine %s answers and is in the scope", t.Name)
		}
	}
	if _, err := r.SIEM.Alerts(ctx, []string{"pf0000000000000000"}); err != nil {
		say(false, "alerts: %v", err)
	} else {
		say(true, "alerts can be read")
	}
	switch _, err := r.SIEM.Events(ctx, []string{"pf0000000000000000"}); {
	case errors.Is(err, siem.ErrCannot):
		say(true, "events: %v. Diagnosis will be less exact", err)
	case err != nil:
		say(false, "events: %v", err)
	default:
		say(true, "events can be read")
	}
	if d := r.Suite.Delivery; d != nil {
		if _, err := d.Find(ctx, []string{"pf0000000000000000"}); err != nil {
			say(false, "delivery: %v", err)
		} else {
			say(true, "the place of delivery can be read")
		}
	}
	for _, c := range r.Suite.Checks {
		rule, err := r.SIEM.Rule(ctx, c.Rule)
		switch {
		case errors.Is(err, siem.ErrCannot):
			say(true, "rule %s: this SIEM does not show its rules", c.Rule)
		case err != nil:
			say(false, "rule %s: %v", c.Rule, err)
		case !rule.Enabled:
			say(false, "rule %s is switched off", c.Rule)
		case rule.Problem != "":
			say(false, "rule %s: %s", c.Rule, rule.Problem)
		case rule.Untraceable != "":
			say(false, "rule %s: %s", c.Rule, rule.Untraceable)
		default:
			say(true, "rule %s (%s)", c.Rule, rule.Name)
		}
	}
	return code, nil
}

type outputs map[string]string

func (o outputs) String() string { return "" }
func (o outputs) Set(s string) error {
	format, path, ok := strings.Cut(s, "=")
	if !ok || report.Formats[format] == nil || path == "" {
		return errors.New("use FORMAT=FILE with json, junit, markdown, html, navigator or text")
	}
	o[format] = path
	return nil
}

func (e Env) run(ctx context.Context, args []string) (int, error) {
	f := e.flags("run")
	out := outputs{}
	f.Var(out, "o", "write FORMAT=FILE, can be repeated (json, junit, markdown, html, navigator, text)")
	if err := f.Parse(args); err != nil {
		return check.ExitUsage, nil
	}
	p, err := one(f.Args(), "suite file")
	if err != nil {
		return check.ExitUsage, err
	}
	r, err := e.load(p)
	if err != nil {
		return check.ExitUsage, err
	}
	for _, path := range out {
		if st, err := os.Stat(filepath.Dir(path)); err != nil || !st.IsDir() {
			return check.ExitUsage, fmt.Errorf("there is no folder for the report %s", path)
		}
	}
	rep, runErr := r.Run(ctx)
	if rep == nil {
		return check.ExitUsage, runErr
	}
	if err := report.Text(e.Out, rep); err != nil {
		return check.ExitInconclusive, err
	}
	for format, path := range out {
		if err := report.WriteFile(path, func(w io.Writer) error { return report.Formats[format](w, rep) }); err != nil {
			return check.ExitInconclusive, err
		}
	}
	code := rep.ExitCode()
	if runErr != nil && code != check.ExitCleanup {
		code = check.ExitInconclusive
	}
	return code, runErr
}

func (e Env) blindSpots(ctx context.Context, args []string) (int, error) {
	f := e.flags("blind-spots")
	path := f.String("json", "", "write the report to this file")
	if err := f.Parse(args); err != nil {
		return check.ExitUsage, nil
	}
	p, err := one(f.Args(), "suite file")
	if err != nil {
		return check.ExitUsage, err
	}
	r, err := e.open(p, true)
	if err != nil {
		return check.ExitUsage, err
	}
	if *path != "" {
		if st, err := os.Stat(filepath.Dir(*path)); err != nil || !st.IsDir() {
			return check.ExitUsage, fmt.Errorf("there is no folder for the report %s", *path)
		}
	}
	rep, runErr := r.Watch(ctx)
	if err := report.WatchText(e.Out, rep); err != nil {
		return check.ExitInconclusive, err
	}
	if *path != "" {
		if err := report.WriteFile(*path, func(w io.Writer) error { return report.WatchJSON(w, rep) }); err != nil {
			return check.ExitInconclusive, err
		}
	}
	code := rep.ExitCode()
	if runErr != nil && code != check.ExitCleanup {
		code = check.ExitInconclusive
	}
	return code, runErr
}

// title gives the plain words for a known test.
func title(drills []*drill.Drill) func(id, name string) string {
	return func(id, name string) string {
		for _, d := range drills {
			if t, _, ok := atomic.Describe(d); d.ID == id && ok {
				return t
			}
		}
		return name
	}
}

func (e Env) daily(ctx context.Context, args []string) (int, error) {
	f := e.flags("daily")
	try := f.Bool("message", false, "only send a message to see whether it arrives, run no drill")
	if err := f.Parse(args); err != nil {
		return check.ExitUsage, nil
	}
	p, err := one(f.Args(), "suite file")
	if err != nil {
		return check.ExitUsage, err
	}
	su, err := check.LoadSuite(p)
	if err != nil {
		return check.ExitUsage, err
	}
	folder := filepath.Dir(p)
	_, secretErr := daily.LoadSecrets(folder)
	send := func(ctx context.Context, m notify.Message) error {
		if su.Notify == nil {
			fmt.Fprintf(e.Out, "%s\n%s\n", m.Subject, strings.Join(m.Lines, "\n"))
			return nil
		}
		return su.Notify.Send(ctx, m, daily.Getenv(folder, su, e.Getenv))
	}
	if *try {
		if su.Notify == nil {
			return check.ExitUsage, errors.New("the suite has no notify section")
		}
		if err := errors.Join(secretErr, send(ctx, daily.TryMessage)); err != nil {
			return check.ExitInconclusive, err
		}
		return 0, nil
	}
	o := daily.Options{Folder: folder, Now: time.Now, Send: send}
	// The names of tests can only be known once the files are read.
	name := title(nil)
	o.Title = func(id, n string) string { return name(id, n) }
	if sc, err := scope.Load(su.Scope); err == nil {
		o.Ends = sc.Expires.Time
	}
	o.Open = func() (*check.Runner, error) {
		if secretErr != nil {
			return nil, secretErr
		}
		r, err := e.load(p)
		if err == nil {
			name = title(r.Drills)
		}
		return r, err
	}
	rep, err := daily.Once(ctx, o)
	if rep == nil {
		return check.ExitInconclusive, err
	}
	if err := report.Text(e.Out, rep); err != nil {
		return check.ExitInconclusive, err
	}
	code := rep.ExitCode()
	if err != nil && code != check.ExitCleanup {
		code = check.ExitInconclusive
	}
	return code, err
}

func (e Env) schedule(_ context.Context, args []string) (int, error) {
	f := e.flags("schedule")
	at := f.String("at", "", "plan the check for this time each day, for example 07:00")
	off := f.Bool("off", false, "take the plan back")
	keep := f.Bool("keep-secrets", false, "copy the passwords and keys of the suite from the environment into a file that only this account can read")
	if err := f.Parse(args); err != nil {
		return check.ExitUsage, nil
	}
	p, err := one(f.Args(), "suite file")
	if err != nil {
		return check.ExitUsage, err
	}
	if p, err = filepath.Abs(p); err != nil {
		return check.ExitUsage, err
	}
	// One account has one plan. That of another suite must not end by accident,
	// because nobody would notice.
	other := func() error {
		if old, err := daily.Look(); err == nil && old.Suite != "" && !old.IsFor(p) {
			return fmt.Errorf("another suite is checked every day: %s. To end that first: provefire schedule --off %s", old.Suite, old.Suite)
		}
		return nil
	}
	if *off || *at != "" {
		if err := other(); err != nil {
			return check.ExitUsage, err
		}
	}
	if *off {
		if err := daily.Off(); err != nil {
			return check.ExitInconclusive, err
		}
		fmt.Fprintln(e.Out, "The daily check is not planned any more. The kept passwords and keys stay in secrets.json next to the suite until you delete it.")
		return 0, nil
	}
	if *at != "" {
		su, err := check.LoadSuite(p)
		if err != nil {
			return check.ExitUsage, err
		}
		kept, err := daily.LoadSecrets(filepath.Dir(p))
		if err != nil {
			return check.ExitUsage, err
		}
		for _, s := range su.Secrets() {
			if v := e.Getenv(s.Name); *keep && v != "" {
				kept[s.Name] = daily.Secret{Value: v, For: s.Address}
			}
			if kept.Get(s.Name, s.Address) == "" {
				return check.ExitUsage, fmt.Errorf("the check could not run by itself, because the %s is not kept. Set %s and use --keep-secrets", s.Kind, s.Name)
			}
		}
		if *keep {
			if err := kept.Save(filepath.Dir(p)); err != nil {
				return check.ExitInconclusive, err
			}
		}
		switch err := daily.Set(e.Self, p, *at); {
		case errors.Is(err, daily.ErrNoPlan):
			return check.ExitInconclusive, fmt.Errorf("%w. With cron, use this line: %s", err, daily.CronLine(e.Self, p, *at))
		case err != nil:
			return check.ExitInconclusive, err
		}
		if err := daily.Planned(filepath.Dir(p), time.Now()); err != nil {
			return check.ExitInconclusive, err
		}
	}
	plan, err := daily.Look()
	if err != nil {
		return check.ExitInconclusive, err
	}
	if err := other(); err != nil {
		return check.ExitGaps, err
	}
	if !plan.On {
		fmt.Fprintln(e.Out, strings.TrimSpace("No daily check is planned. "+plan.Note))
		return check.ExitGaps, nil
	}
	fmt.Fprintf(e.Out, "Every day at %s: %s\n", plan.At, report.Clean(plan.Suite))
	if plan.Note != "" {
		fmt.Fprintln(e.Out, plan.Note)
	}
	return 0, nil
}

func (e Env) diff(_ context.Context, args []string) (int, error) {
	if len(args) != 2 {
		return check.ExitUsage, errors.New("diff needs two JSON reports")
	}
	var reps [2]check.Report
	for i, p := range args {
		b, err := os.ReadFile(p)
		if err == nil {
			err = json.Unmarshal(b, &reps[i])
		}
		if err == nil && reps[i].Schema != 1 {
			err = errors.New("this is not a report of this version")
		}
		if err != nil {
			return check.ExitUsage, fmt.Errorf("%s: %w", p, err)
		}
	}
	worse, err := report.Diff(e.Out, &reps[0], &reps[1])
	if worse {
		return check.ExitGaps, err
	}
	return 0, err
}

func (e Env) cleanup(context.Context, []string) (int, error) {
	r, err := agent.NewRunner(e.Root)
	if err != nil {
		return check.ExitCleanup, err
	}
	got, err := r.Recover()
	if err != nil {
		return check.ExitCleanup, err
	}
	code := 0
	for _, c := range got {
		if c.OK {
			fmt.Fprintf(e.Out, "cleaned %s\n", c.Token)
			continue
		}
		code = check.ExitCleanup
		fmt.Fprintf(e.Out, "NOT CLEAN %s: %s\n", c.Token, strings.Join(c.Left, ", "))
	}
	if len(got) == 0 {
		fmt.Fprintln(e.Out, "nothing to clean")
	}
	return code, nil
}

func (e Env) agent(ctx context.Context, args []string) (int, error) {
	f := e.flags("agent")
	o := agent.Options{Version: e.Version, Root: e.Root, Builtin: e.Builtin}
	f.StringVar(&o.HostLog, "host-log", "", "log of this machine that may be searched for tokens, for example /var/log/audit/audit.log, or on Windows Microsoft-Windows-Sysmon/Operational")
	f.BoolVar(&o.AllowCustom, "allow-custom", false, "accept drills that are not part of ProveFire")
	if err := f.Parse(args); err != nil {
		return check.ExitUsage, nil
	}
	if o.HostLog != "" {
		if err := agent.CheckHostLog(o.HostLog); err != nil {
			return check.ExitUsage, err
		}
	}
	if err := agent.Serve(ctx, e.In, e.Out, o); err != nil {
		return check.ExitInconclusive, err
	}
	return 0, nil
}

func (e Env) ui(ctx context.Context, args []string) (int, error) {
	f := e.flags("ui")
	port := f.Int("port", 0, "use this port instead of a free one")
	quiet := f.Bool("no-browser", false, "only print the address")
	if err := f.Parse(args); err != nil {
		return check.ExitUsage, nil
	}
	o := ui.Options{Version: e.Version, Self: []string{e.Self, "agent"}, Getenv: e.Getenv, Local: runtime.GOOS == "linux" || runtime.GOOS == "windows", Out: e.Out, Port: *port, Open: ui.OpenBrowser}
	if *quiet {
		o.Open = nil
	}
	switch f.NArg() {
	case 0:
		dir, err := os.UserConfigDir()
		if err != nil {
			return check.ExitUsage, err
		}
		o.Suite = filepath.Join(dir, "provefire", "suite.yaml")
	case 1:
		p, err := filepath.Abs(f.Arg(0))
		if err != nil {
			return check.ExitUsage, err
		}
		o.Suite = p
	default:
		return check.ExitUsage, errors.New("expected at most one suite file")
	}
	if err := ui.Serve(ctx, o); err != nil {
		return check.ExitInconclusive, err
	}
	return 0, nil
}
