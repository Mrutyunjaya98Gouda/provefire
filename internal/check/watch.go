package check

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/activity"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/siem"
)

// WatchSchema names the form of a WatchReport. It is a text, so that no program
// takes it for the report of a run.
const WatchSchema = "blind-spots/1"

// WatchReport says for each machine what its sensors see.
type WatchReport struct {
	Schema   string    `json:"schema"`
	Version  string    `json:"version"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Approval string    `json:"approval"`
	Machines []Watched `json:"machines"`
	// NotTried is activity that ProveFire never performs.
	NotTried []string `json:"not_tried"`
}

// WatchState is the answer for one machine.
type WatchState string

const (
	// Watching means that everything that was tried reached the SIEM.
	Watching WatchState = "watching"
	// Partly means that some kinds of activity reach the SIEM and others do not.
	Partly WatchState = "partly"
	// Silent means that nothing of what was tried reached the SIEM.
	Silent WatchState = "silent"
	// Stopped means that a sensor does not run or cannot work.
	Stopped WatchState = "stopped"
	// Unclear means that nobody knows. It never counts as good.
	Unclear WatchState = "unknown"
)

// Watched is one machine.
type Watched struct {
	Target   string         `json:"target"`
	System   string         `json:"system,omitempty"`
	Hostname string         `json:"hostname,omitempty"`
	State    WatchState     `json:"state"`
	Detail   string         `json:"detail"`
	Kinds    []Kind         `json:"kinds"`
	Before   *agent.Sensors `json:"sensors_before,omitempty"`
	After    *agent.Sensors `json:"sensors_after,omitempty"`
	Contact  *siem.Contact  `json:"contact,omitempty"`
	Error    string         `json:"error,omitempty"`

	named bool // the settings name sensors that must run
}

// KindState is the answer for one kind of activity.
type KindState string

const (
	Seen KindState = "seen"
	// Unseen left no trace in the SIEM, and none in the machine's own log if that
	// could be read.
	Unseen KindState = "unseen"
	// Lost is in the machine's own log, but not in the SIEM.
	Lost KindState = "lost"
	// NotPermitted was not tried, because the scope does not allow it.
	NotPermitted KindState = "not-permitted"
	KindUnknown  KindState = "unknown"
)

// Kind is one kind of activity.
type Kind struct {
	Kind     string        `json:"kind"`
	Drill    string        `json:"drill"`
	Name     string        `json:"name"`
	State    KindState     `json:"state"`
	Detail   string        `json:"detail,omitempty"`
	KnownGap string        `json:"known_gap,omitempty"`
	Attempt  *agent.Result `json:"attempt,omitempty"`

	token string
}

// maxAnswer is how much one answer of an agent about its machine may hold.
const maxAnswer = 1 << 20

func tooLong(v any) bool {
	b, err := json.Marshal(v)
	return err != nil || len(b) > maxAnswer
}

func (k *Kind) set(s KindState, detail string) { k.State, k.Detail = s, detail }

// Watch tries everyday activity on each machine and looks whether it arrives.
// It also reads which security programs run. It changes none of them.
func (r *Runner) Watch(ctx context.Context) (*WatchReport, error) {
	rep := &WatchReport{Schema: WatchSchema, Version: r.Version, Started: time.Now().UTC(), Approval: r.approval(), NotTried: activity.NotTried}
	for _, t := range r.Suite.Targets {
		rep.Machines = append(rep.Machines, r.watchTarget(ctx, t))
	}
	rep.Finished = time.Now().UTC()
	return rep, ctx.Err()
}

func (r *Runner) watchTarget(ctx context.Context, t Target) Watched {
	w := Watched{Target: t.Name, System: t.OS(), named: len(t.Sensors) > 0}
	for _, k := range activity.Kinds(w.System) {
		d := activity.Drill(w.System, k)
		w.Kinds = append(w.Kinds, Kind{Kind: k, Drill: d.ID, Name: d.Name, State: KindUnknown, Detail: "it was not tried", token: newToken()})
	}
	r.notify(t.Name, StageConnect, "")
	r.Log("%s: connecting", t.Name)
	s, err := dial(ctx, r.command(t, false))
	if err == nil {
		defer s.close()
		w.Hostname = s.hello.Hostname
		err = r.admit(t, s)
	}
	if err != nil {
		w.State, w.Detail, w.Error = Unclear, "nothing was tried: "+err.Error(), err.Error()
		return w
	}
	w.Before = lookAtSensors(ctx, s, t.Sensors)
	r.try(ctx, s, &w)
	r.arrival(ctx, s, &w)
	w.After = lookAtSensors(ctx, s, t.Sensors)
	for i := range w.Kinds {
		k := &w.Kinds[i]
		k.KnownGap = r.knownGap(k.Drill, "", false)
	}
	w.judge()
	return w
}

func lookAtSensors(ctx context.Context, s *session, expected []string) *agent.Sensors {
	a, err := s.ask(ctx, 0, agent.Request{Sensors: &agent.Expected{Names: expected}})
	out := a.Sensors
	switch {
	case err != nil:
		out = &agent.Sensors{Incomplete: "the agent did not say: " + err.Error()}
	case out == nil || out.Time.IsZero():
		out = &agent.Sensors{Incomplete: cmp.Or(out.Why(), "the agent did not say which security programs run")}
	case tooLong(out):
		out = &agent.Sensors{Incomplete: "the agent sent more than a machine can have"}
	}
	// The names that somebody expects stay in the list, as unknown.
	for _, e := range expected {
		if !slices.ContainsFunc(out.Sensors, func(x agent.Sensor) bool { return x.ID == e }) {
			out.Sensors = append(out.Sensors, agent.Sensor{ID: e, Name: e, State: agent.SensorUnknown, Detail: "the agent did not say whether it runs"})
		}
	}
	return out
}

// try performs the kinds of activity that the scope allows.
func (r *Runner) try(ctx context.Context, s *session, w *Watched) {
	for i := range w.Kinds {
		k := &w.Kinds[i]
		d := activity.Drill(w.System, k.Kind)
		if err := r.Scope.AllowDrill(d); err != nil {
			k.set(NotPermitted, "the permission does not cover it: "+err.Error())
			continue
		}
		r.Log("%s: %s", w.Target, d.Name)
		r.notify(w.Target, StageTest, d.ID)
		r.attempt(ctx, s, k, d)
		if ctx.Err() != nil || k.Attempt != nil && !k.Attempt.Cleanup.OK {
			return // do not add more to a machine that could not be cleaned
		}
	}
}

// attempt performs one kind of activity.
func (r *Runner) attempt(ctx context.Context, s *session, k *Kind, d *drill.Drill) {
	a, err := s.ask(ctx, agent.DefaultTimeout, agent.Request{Step: &agent.Step{Token: k.token, Drill: d.ID, Variant: d.Attack[0].ID, Digest: d.Digest}})
	switch {
	case err != nil:
		k.Detail = "the agent gave no result: " + err.Error()
	case a.Result == nil || a.Result.Token != k.token || tooLong(a.Result):
		k.Detail = "the agent gave no usable result"
	case a.Result.Outcome != agent.Ran:
		k.Attempt, k.Detail = a.Result, "it could not be tried: "+string(a.Result.Outcome)+": "+a.Result.Reason
	default:
		k.Attempt, k.Detail = a.Result, "nobody has looked for it yet"
	}
}

func (k *Kind) ran() bool { return k.Attempt != nil && k.Attempt.Outcome == agent.Ran }

// arrival looks for the marks, in the SIEM until the wait is over, and then in
// the machine's own log.
func (r *Runner) arrival(ctx context.Context, s *session, w *Watched) {
	var tokens []string
	var last time.Time
	for _, k := range w.Kinds {
		if k.ran() {
			tokens = append(tokens, k.token)
			last = k.Attempt.Finished
		}
	}
	if len(tokens) == 0 {
		return
	}
	r.notify(w.Target, StageWait, "")
	r.Log("%s: waiting for the events", w.Target)
	seen, crowded, err := r.awaitMarks(ctx, w, tokens)

	r.notify(w.Target, StageExplain, "")
	logErr := error(siem.ErrCannot)
	var logs map[string]agent.Found
	if s.hello.HostLog != "" {
		var a agent.Reply
		a, logErr = s.ask(ctx, 0, agent.Request{Search: tokens})
		logs = a.Search
	}
	for i := range w.Kinds {
		k := &w.Kinds[i]
		if !k.ran() {
			continue
		}
		lines := logs[k.token].Lines
		k.judge(seen[k.token], crowded[k.token], err, marked(k, lines), len(lines) >= agent.MaxLines, logErr)
	}
	if h, ok := r.SIEM.(siem.Hearer); ok {
		c, err := h.Heard(ctx, w.Hostname)
		if err != nil {
			c = siem.Contact{Detail: err.Error()}
		}
		// Only an event from after the activity shows that others still arrive.
		if !c.Last.After(last) {
			c.Old = true
		}
		w.Contact = &c
	}
}

func marked(k *Kind, lines []string) bool {
	return slices.ContainsFunc(lines, func(l string) bool { return activity.ShownBy(k.Kind, k.token, l) })
}

// awaitMarks asks the SIEM until every mark is there or the time is over. What
// was seen once stays seen, but the last answer decides whether a missing mark
// means anything.
func (r *Runner) awaitMarks(ctx context.Context, w *Watched, tokens []string) (seen, crowded map[string]bool, err error) {
	end := time.Now().Add(time.Duration(r.Suite.Wait))
	seen, crowded = map[string]bool{}, map[string]bool{}
	for {
		var events map[string][]siem.Event
		events, err = r.SIEM.Events(ctx, tokens)
		for i := range w.Kinds {
			k := &w.Kinds[i]
			found := events[k.token]
			crowded[k.token] = siem.Full(found)
			for _, e := range found {
				if b, bad := json.Marshal(e.Fields); bad == nil && activity.ShownBy(k.Kind, k.token, string(b)) {
					seen[k.token] = true
				}
			}
		}
		left := time.Until(end)
		if len(seen) == len(tokens) || left <= 0 || ctx.Err() != nil || errors.Is(err, siem.ErrCannot) {
			return seen, crowded, cmp.Or(ctx.Err(), err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(min(r.Poll, left)):
		}
	}
}

func (k *Kind) judge(seen, crowded bool, siemErr error, logged, fullLog bool, logErr error) {
	noLog := logErr == nil && !logged && !fullLog
	switch {
	case seen:
		k.set(Seen, "it arrived")
	case siemErr != nil:
		k.set(KindUnknown, "it is not known whether it arrived: "+siemErr.Error())
		if noLog {
			k.Detail += ". It is not in the machine's own log either"
		}
	case crowded:
		k.set(KindUnknown, "there were too many events around it to be sure")
	case logged:
		k.set(Lost, "it is in the machine's own log, but it did not arrive")
	case k.Kind == activity.Network && !noLog:
		// Many sensors leave out connections inside a machine on purpose.
		k.set(KindUnknown, "it did not arrive. That can be on purpose, because the connection stayed inside the machine")
	case noLog:
		k.set(Unseen, "it did not arrive, and it is not in the machine's own log")
	default:
		k.set(Unseen, "it did not arrive. The machine's own log could not be read")
	}
}

// judge puts everything together for one machine. Anything that is not known
// keeps the answer from being good.
func (w *Watched) judge() {
	n := map[KindState]int{}
	var missing, unclear []string
	for _, k := range w.Kinds {
		n[k.State]++
		switch {
		case k.State == Unseen || k.State == Lost:
			missing = append(missing, lower(k.Name))
		case k.State == KindUnknown:
			unclear = append(unclear, lower(k.Name))
		}
	}
	bad, off, runs, open := w.sensors()
	miss := n[Unseen] + n[Lost]
	heard := w.Contact != nil && !w.Contact.Old
	cut := w.Contact != nil && w.Contact.Cut
	nothing := n[Seen] == 0 && (miss > 0 || cut)
	switch {
	case len(bad) > 0:
		w.State, w.Detail = Stopped, strings.Join(bad, ". ")
	case nothing && len(off) > 0 && !heard:
		w.State, w.Detail = Stopped, "none of the activity arrived. "+strings.Join(off, ". ")
	case nothing && !heard:
		w.State, w.Detail = Silent, "none of the activity arrived"+silence(n[Lost] > 0, runs)
	case miss > 0:
		w.State, w.Detail = Partly, "not seen: "+strings.Join(missing, ", ")
		if n[Seen] == 0 {
			w.Detail += ". Other events of this machine still arrive"
		}
	case n[Seen] == 0 || n[KindUnknown] > 0 || len(open) > 0:
		w.State, w.Detail = Unclear, "it is not known whether everything is seen"
	default:
		w.State, w.Detail = Watching, "everything that was tried arrived"
		if !w.named {
			w.Detail += ". The settings name no sensor that must run here, so one that is gone would not be noticed"
		}
	}
	if len(open) > 0 {
		w.Detail += ". " + strings.Join(open, ". ")
	}
	if len(unclear) > 0 {
		w.Detail += ". Not clear: " + strings.Join(unclear, ", ")
	}
	if w.Contact != nil && w.Contact.Detail != "" && w.State != Watching {
		w.Detail += ". Contact: " + w.Contact.Detail
	}
}

// silence says where the way to the SIEM seems to end.
func silence(recorded bool, runs []string) string {
	switch {
	case recorded:
		return ". The machine wrote it down, so the way from there to the SIEM is broken"
	case len(runs) > 0:
		return ", although something runs that should send it: " + strings.Join(runs, ", ")
	}
	return ", and no known sensor was found on it"
}

// sensors sorts the programs by what the later look says, and compares it with
// the first one. open is all that keeps the answer from being good.
func (w *Watched) sensors() (bad, off, runs, open []string) {
	if w.Contact != nil && w.Contact.Cut {
		open = append(open, "the SIEM says that it has lost this machine")
	}
	if w.After == nil {
		return
	}
	if w.After.Time.IsZero() || w.After.Incomplete != "" {
		open = append(open, "the security programs could not be listed completely: "+w.After.Incomplete)
	}
	for _, s := range w.After.Sensors {
		text := s.Name + ": " + s.Detail
		switch s.State {
		case agent.SensorStopped, agent.SensorPaused:
			bad = append(bad, text)
		case agent.SensorOff:
			off = append(off, text)
		case agent.SensorRunning:
			if s.Detail != "" {
				text = s.Name + " (" + s.Detail + ")"
			} else {
				text = s.Name
			}
			runs = append(runs, text)
		default:
			open = append(open, text)
		}
	}
	if w.Before != nil {
		ended, doubts := w.changes()
		bad, open = append(bad, ended...), append(open, doubts...)
	}
	return
}

// changes says what happened between the two looks. What arrived shows only that
// a sensor worked at some moment.
func (w *Watched) changes() (ended, doubts []string) {
	if w.Before.Time.IsZero() {
		doubts = append(doubts, "it is not known which security programs ran at the start")
	}
	for _, s := range w.Before.Sensors {
		var now agent.SensorState // empty: it is not in the list any more
		if i := slices.IndexFunc(w.After.Sensors, func(x agent.Sensor) bool { return x.ID == s.ID }); i >= 0 {
			now = w.After.Sensors[i].State
		}
		switch {
		case s.State == agent.SensorRunning && (now == agent.SensorOff || now == "" && w.After.Incomplete == ""):
			ended = append(ended, s.Name+": it ended during this check")
		case (s.State == agent.SensorStopped || s.State == agent.SensorPaused) && now == agent.SensorRunning:
			doubts = append(doubts, s.Name+": it did not work at the start of this check: "+s.Detail)
		}
	}
	if lost := w.After.Audit.Lost; lost > w.Before.Audit.Lost {
		doubts = append(doubts, fmt.Sprintf("the kernel threw away %d records during this check, because they were not taken in time", lost-w.Before.Audit.Lost))
	}
	return
}

func lower(s string) string { return strings.ToLower(s[:1]) + s[1:] }

// ExitCode sums up a report about blind spots. The codes grow with how serious
// they are.
func (rep *WatchReport) ExitCode() int {
	if len(rep.Machines) == 0 {
		return ExitInconclusive
	}
	code := ExitOK
	for _, m := range rep.Machines {
		code = max(code, m.exitCode())
	}
	return code
}

// exitCode judges one machine. An accepted gap counts for its kind of activity
// only, never for a sensor that has stopped or that nobody knows about.
func (w *Watched) exitCode() int {
	unknown, blind, seen := false, false, false
	for _, k := range w.Kinds {
		if k.Attempt != nil && !k.Attempt.Cleanup.OK {
			return ExitCleanup
		}
		seen = seen || k.State == Seen
		if k.KnownGap == "" {
			unknown = unknown || k.State == KindUnknown
			blind = blind || k.State == Unseen || k.State == Lost
		}
	}
	_, _, _, doubts := w.sensors()
	switch {
	case w.State == Watching:
		return ExitOK
	case w.State == Stopped || w.State == Silent:
		return ExitGaps
	case unknown:
		return ExitInconclusive
	case w.State == Partly && blind:
		return ExitGaps
	case len(doubts) > 0 || w.State != Partly && !seen:
		return ExitInconclusive
	}
	return ExitOK
}
