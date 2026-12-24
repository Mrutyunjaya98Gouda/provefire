package check

import (
	"context"
	"encoding/json"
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

// scripted is an agent that gives one fixed answer.
func scripted(t *testing.T, reply string) *session {
	t.Helper()
	hello, _ := json.Marshal(agent.Hello{Protocol: agent.Protocol, Time: time.Now(), Hostname: "h"})
	s, err := dial(context.Background(), []string{"/bin/sh", "-c", `printf '%s\n' "$1"; read x; eval "$2"; cat >/dev/null`, "sh", string(hello), reply})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.close)
	return s
}

// A machine that leaves out what it was asked for, or sends masses of data, is
// not believed.
func TestBrokenAnswersAboutSensors(t *testing.T) {
	const start = `{"sensors":{"time":"2026-12-24T12:00:00Z","sensors":[`
	for name, reply := range map[string]string{
		"nothing about auditd": `printf '%s\n' '` + start + `]}}'`,
		"another sensor":       `printf '%s\n' '` + start + `{"id":"falco","name":"Falco","state":"running"}]}}'`,
		"too much":             `printf '%s' '` + start + `{"id":"auditd","state":"running","detail":"'; head -c 3000000 /dev/zero | tr '\0' x; echo '"}]}}'`,
		"no time":              `printf '%s\n' '{"sensors":{"sensors":[{"id":"auditd","state":"stopped"}]}}'`,
		"an error":             `echo '{"error":"no"}'`,
	} {
		got := lookAtSensors(context.Background(), scripted(t, reply), []string{"auditd"})
		w := Watched{After: got, Kinds: []Kind{{Kind: activity.Program, Name: "P", State: Seen}}}
		w.judge()
		if w.State == Watching {
			t.Errorf("%s: %s", name, w.State)
		}
		if b, _ := json.Marshal(got); len(b) > maxAnswer {
			t.Errorf("%s: %d bytes were kept", name, len(b))
		}
	}
}

// An answer that belongs to another attempt says nothing about this one.
func TestAnswerForAnotherAttempt(t *testing.T) {
	for name, reply := range map[string]string{
		"another token": `{"result":{"token":"pf0000000000000000","outcome":"ran","cleanup":{"ok":true}}}`,
		"no result":     `{}`,
	} {
		s := scripted(t, `printf '%s\n' '`+reply+`'`)
		k := Kind{Kind: activity.Program, token: newToken()}
		(&Runner{}).attempt(context.Background(), s, &k)
		if k.ran() {
			t.Errorf("%s was taken as an attempt", name)
		}
	}
}
