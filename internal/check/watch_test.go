package check

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/activity"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/siem"
)

func TestJudgeKind(t *testing.T) {
	boom := errors.New("boom")
	for name, c := range map[string]struct {
		kind                           string
		seen, crowded, logged, fullLog bool
		siemErr, logErr                error
		want                           KindState
	}{
		"arrived":                            {seen: true, want: Seen},
		"arrived, log unreadable":            {seen: true, logErr: boom, want: Seen},
		"recorded, not sent":                 {logged: true, want: Lost},
		"not recorded":                       {want: Unseen},
		"not arrived, log unreadable":        {logErr: boom, want: Unseen},
		"SIEM does not answer":               {siemErr: boom, logged: true, want: KindUnknown},
		"SIEM does not answer, not recorded": {siemErr: boom, want: KindUnknown},
		"too many events":                    {crowded: true, want: KindUnknown},
		"network, not recorded":              {kind: activity.Network, want: Unseen},
		"network, recorded":                  {kind: activity.Network, logged: true, want: Lost},
		"network, log unreadable":            {kind: activity.Network, logErr: boom, want: KindUnknown},
		"network, log has too many lines":    {kind: activity.Network, fullLog: true, want: KindUnknown},
	} {
		k := Kind{Kind: c.kind}
		k.judge(c.seen, c.crowded, c.siemErr, c.logged, c.fullLog, c.logErr)
		if k.State != c.want || k.Detail == "" {
			t.Errorf("%s: %s (%s), want %s", name, k.State, k.Detail, c.want)
		}
	}
}

func TestJudgeMachine(t *testing.T) {
	all := func(s KindState) []KindState { return []KindState{s, s, s, s} }
	now := time.Now()
	with := func(ss ...agent.Sensor) *agent.Sensors { return &agent.Sensors{Time: now, Sensors: ss} }
	run := agent.Sensor{ID: "a", Name: "A", State: agent.SensorRunning}
	stop := agent.Sensor{ID: "b", Name: "B", State: agent.SensorStopped, Detail: "gone"}
	pause := agent.Sensor{ID: "b", Name: "B", State: agent.SensorPaused, Detail: "paused"}
	off := agent.Sensor{ID: "b", Name: "B", State: agent.SensorOff, Detail: "off"}
	unsure := agent.Sensor{ID: "b", Name: "B", State: agent.SensorUnknown, Detail: "hidden"}
	fresh, old := &siem.Contact{Last: now}, &siem.Contact{Last: now, Old: true}
	for name, c := range map[string]struct {
		kinds         []KindState
		before, after *agent.Sensors
		contact       *siem.Contact
		want          WatchState
		says          string
		exit          int
	}{
		"fine":                                  {kinds: all(Seen), after: with(run), want: Watching},
		"fine, no known sensor":                 {kinds: all(Seen), after: with(), want: Watching},
		"some not permitted":                    {kinds: []KindState{Seen, NotPermitted, NotPermitted, Seen}, after: with(run), want: Watching},
		"none permitted":                        {kinds: all(NotPermitted), after: with(run), want: Unclear, exit: ExitInconclusive},
		"one unknown":                           {kinds: []KindState{Seen, Seen, KindUnknown, Seen}, after: with(run), want: Unclear, says: "Not clear", exit: ExitInconclusive},
		"all unknown":                           {kinds: all(KindUnknown), after: with(run), want: Unclear, exit: ExitInconclusive},
		"all seen, a sensor stopped":            {kinds: all(Seen), after: with(run, stop), want: Stopped, says: "B: gone", exit: ExitGaps},
		"all seen, a sensor paused":             {kinds: all(Seen), after: with(pause), want: Stopped, exit: ExitGaps},
		"all seen, a sensor off on purpose":     {kinds: all(Seen), after: with(run, off), want: Watching},
		"all seen, a sensor unknown":            {kinds: all(Seen), after: with(run, unsure), want: Unclear, says: "hidden", exit: ExitInconclusive},
		"all seen, no list of sensors":          {kinds: all(Seen), after: &agent.Sensors{Incomplete: "x"}, want: Unclear, says: "could not be listed", exit: ExitInconclusive},
		"all seen, a sensor ended meanwhile":    {kinds: all(Seen), before: with(run), after: with(), want: Stopped, says: "ended during", exit: ExitGaps},
		"unknown, a sensor stopped":             {kinds: all(KindUnknown), after: with(stop), want: Stopped, exit: ExitGaps},
		"some missing":                          {kinds: []KindState{Seen, Unseen, Seen, Seen}, after: with(run), want: Partly, says: "not seen", exit: ExitGaps},
		"some missing, some unknown":            {kinds: []KindState{Seen, Unseen, KindUnknown, Seen}, after: with(run), want: Partly, says: "Not clear", exit: ExitInconclusive},
		"nothing, recorded":                     {kinds: all(Lost), after: with(run), contact: old, want: Silent, says: "the way from there", exit: ExitGaps},
		"nothing, sensor runs":                  {kinds: all(Unseen), after: with(run), contact: old, want: Silent, says: "should send it: A", exit: ExitGaps},
		"nothing, no sensor":                    {kinds: all(Unseen), after: with(), want: Silent, says: "no known sensor", exit: ExitGaps},
		"nothing, sensor switched off":          {kinds: all(Unseen), after: with(off), want: Stopped, exit: ExitGaps},
		"nothing, but other events arrive":      {kinds: all(Unseen), after: with(run), contact: fresh, want: Partly, says: "Other events", exit: ExitGaps},
		"unknown, SIEM says that it is cut off": {kinds: all(KindUnknown), after: with(run), contact: &siem.Contact{Cut: true, Old: true}, want: Silent, exit: ExitGaps},
		"nothing but an unknown one":            {kinds: []KindState{Unseen, Unseen, Unseen, KindUnknown}, after: with(run), want: Silent, says: "Not clear", exit: ExitGaps},
	} {
		w := Watched{Before: c.before, After: c.after, Contact: c.contact}
		for i, s := range c.kinds {
			w.Kinds = append(w.Kinds, Kind{Kind: activity.Kinds("linux")[i], Name: activity.Drill("linux", activity.Kinds("linux")[i]).Name, State: s})
		}
		w.judge()
		if w.State != c.want || !strings.Contains(w.Detail, c.says) || w.Detail == "" {
			t.Errorf("%s: %s (%s), want %s with %q", name, w.State, w.Detail, c.want, c.says)
		}
		if code := (&WatchReport{Machines: []Watched{w}}).ExitCode(); code != c.exit {
			t.Errorf("%s: exit %d, want %d", name, code, c.exit)
		}
	}
}

// An accepted gap is about one kind. It must not hide a sensor that has stopped.
func TestAcceptedBlindSpots(t *testing.T) {
	m := func(state WatchState, kinds ...KindState) *WatchReport {
		w := Watched{State: state, After: &agent.Sensors{Time: time.Now()}}
		for _, k := range kinds {
			gap := ""
			if k != Seen {
				gap = "accepted"
			}
			w.Kinds = append(w.Kinds, Kind{State: k, KnownGap: gap})
		}
		return &WatchReport{Machines: []Watched{w}}
	}
	for want, reps := range map[int][]*WatchReport{
		ExitOK:           {m(Partly, Seen, Unseen), m(Unclear, Seen, KindUnknown), m(Partly, Seen, Unseen, KindUnknown)},
		ExitGaps:         {m(Stopped, Seen, Unseen), m(Silent, Unseen, Unseen)},
		ExitInconclusive: {m(Unclear, KindUnknown, KindUnknown), {}},
	} {
		for _, r := range reps {
			if got := r.ExitCode(); got != want {
				t.Errorf("%+v: %d, want %d", r.Machines, got, want)
			}
		}
	}
	dirty := m(Watching, Seen)
	dirty.Machines[0].Kinds[0].Attempt = &agent.Result{Cleanup: agent.Cleanup{OK: false}}
	if dirty.ExitCode() != ExitCleanup {
		t.Error("a failed cleanup was not reported")
	}
}

func TestLostRecordsAreNamed(t *testing.T) {
	w := Watched{Kinds: []Kind{{Kind: activity.File, Name: "X", State: Unseen}, {Kind: activity.Program, Name: "Y", State: Seen}},
		Before: &agent.Sensors{Time: time.Now(), Audit: agent.Audit{Lost: 3}}, After: &agent.Sensors{Time: time.Now(), Audit: agent.Audit{Lost: 10}}}
	w.judge()
	if !strings.Contains(w.Detail, "threw away 7 records") {
		t.Error(w.Detail)
	}
}

func TestSuiteNamesSensors(t *testing.T) {
	text := "schema: 1\nscope: s\ntargets: [{name: a, sensors: [%]}]\nsiem: {files: {alerts: {file: x}}}\nchecks: [{drill: d, rule: r}]\n"
	s, err := ParseSuite([]byte(strings.Replace(text, "%", "auditd, my.sensor", 1)))
	if err != nil || !slices.Equal(s.Targets[0].Sensors, []string{"auditd", "my.sensor"}) {
		t.Errorf("%v %+v", err, s)
	}
	if _, err := ParseSuite([]byte(strings.Replace(text, "%", "'-x y'", 1))); err == nil {
		t.Error("an option was taken as a name")
	}
}
