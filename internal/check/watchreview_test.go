package check

import (
	"strings"
	"testing"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/activity"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/siem"
)

// Everything arrived in each case. The rest decides, and none of it may look good.
func TestSeenIsNotEnough(t *testing.T) {
	now := time.Now()
	with := func(state agent.SensorState) *agent.Sensors {
		return &agent.Sensors{Time: now, Sensors: []agent.Sensor{{ID: "a", Name: "A", State: state, Detail: "x"}}}
	}
	lost := with(agent.SensorRunning)
	lost.Audit.Lost = 5
	hidden := with(agent.SensorRunning)
	hidden.Incomplete = "programs are hidden"
	for name, c := range map[string]struct {
		before, after *agent.Sensors
		contact       *siem.Contact
		want          WatchState
		says          string
		exit          int
	}{
		"control":                          {before: with(agent.SensorRunning), after: with(agent.SensorRunning), want: Watching, exit: ExitOK},
		"switched off meanwhile":           {before: with(agent.SensorRunning), after: with(agent.SensorOff), want: Stopped, says: "ended during", exit: ExitGaps},
		"paused at the start":              {before: with(agent.SensorPaused), after: with(agent.SensorRunning), want: Unclear, says: "at the start", exit: ExitInconclusive},
		"stopped at the start":             {before: with(agent.SensorStopped), after: with(agent.SensorRunning), want: Unclear, says: "at the start", exit: ExitInconclusive},
		"the first look failed":            {before: &agent.Sensors{}, after: with(agent.SensorRunning), want: Unclear, exit: ExitInconclusive},
		"the list has gaps":                {before: with(agent.SensorRunning), after: hidden, want: Unclear, says: "programs are hidden", exit: ExitInconclusive},
		"the kernel threw records away":    {before: with(agent.SensorRunning), after: lost, want: Unclear, says: "threw away 5", exit: ExitInconclusive},
		"the SIEM says it is disconnected": {before: with(agent.SensorRunning), after: with(agent.SensorRunning), contact: &siem.Contact{Cut: true, Old: true, Detail: "disconnected"}, want: Unclear, says: "disconnected", exit: ExitInconclusive},
	} {
		w := Watched{Before: c.before, After: c.after, Contact: c.contact, Kinds: []Kind{{Kind: activity.Program, Name: "P", State: Seen}}}
		w.judge()
		if w.State != c.want || !strings.Contains(w.Detail, c.says) {
			t.Errorf("%s: %s (%s), want %s with %q", name, w.State, w.Detail, c.want, c.says)
		}
		if got := (&WatchReport{Machines: []Watched{w}}).ExitCode(); got != c.exit {
			t.Errorf("%s: exit %d, want %d", name, got, c.exit)
		}
	}
}

// An accepted gap must not hide that nobody knows whether a sensor runs.
func TestAcceptedGapDoesNotHideAnUnknownSensor(t *testing.T) {
	w := Watched{After: &agent.Sensors{Time: time.Now(), Sensors: []agent.Sensor{{ID: "a", Name: "A", State: agent.SensorUnknown, Detail: "hidden"}}},
		Kinds: []Kind{{Kind: activity.Program, Name: "P", State: Seen}, {Kind: activity.File, Name: "F", State: Unseen, KnownGap: "accepted"}}}
	w.judge()
	if got := (&WatchReport{Machines: []Watched{w}}).ExitCode(); w.State != Partly || got != ExitInconclusive || !strings.Contains(w.Detail, "hidden") {
		t.Errorf("%s (%s) exit %d", w.State, w.Detail, got)
	}
}
