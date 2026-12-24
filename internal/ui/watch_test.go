//go:build linux

package ui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/activity"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
)

// activityWithSensor performs an activity and stands in for a sensor that sees
// everything but new files.
func activityWithSensor() int {
	token := os.Getenv(agent.TokenEnv)
	if err := activity.Main(os.Args[2:], token); err != nil {
		return 1
	}
	if work, _ := os.Getwd(); os.Args[2] == activity.Program || os.Args[2] == activity.Network {
		f, err := os.OpenFile(filepath.Join(work, "../../../../events"), os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			return 1
		}
		defer f.Close()
		fmt.Fprintf(f, "{\"cwd\":%q,\"what\":%q}\n", work, activity.Trace(os.Args[2], token))
	}
	return 0
}

func watchBench(t *testing.T) *started {
	t.Helper()
	s := bench(t, loudAndSilent)
	p := filepath.Join(s.dir, "suite.yaml")
	b, _ := os.ReadFile(p)
	text := strings.Replace(string(b), "alerts: {file: "+s.dir+"/alerts}", "alerts: {file: "+s.dir+"/alerts}, events: {file: "+s.dir+"/events}", 1)
	sc := filepath.Join(s.dir, "scope.yaml")
	c, _ := os.ReadFile(sc)
	for path, x := range map[string]string{p: text, filepath.Join(s.dir, "events"): "", sc: strings.Replace(string(c), "[workspace]", "[read-only, workspace]", 1)} {
		if err := os.WriteFile(path, []byte(x), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func TestBlindSpotsThroughThePage(t *testing.T) {
	s := watchBench(t)
	if code, _ := s.post("blind-spots", watchIn{"old"}, nil); code != 409 {
		t.Errorf("an old view started a check: %d", code)
	}
	st := s.state()
	if len(st.Activities) != 4 || !st.Activities[0].Permitted || st.Activities[2].Permitted {
		t.Errorf("%+v", st.Activities)
	}
	if code, text := s.post("blind-spots", watchIn{st.Plan}, nil); code != 200 {
		t.Fatal(text)
	}
	if code, _ := s.post("run", startIn{[]string{"placeholder"}, st.Plan}, nil); code != 409 && code != 400 {
		t.Errorf("a second check started: %d", code)
	}
	if p := s.ended(); p.Error != "" {
		t.Fatal(p.Error)
	}
	st = s.state()
	if len(st.Watches) != 1 || st.Watches[0].Summary != "0 of 1 computers are watched" || len(st.Runs) != 0 {
		t.Fatalf("%+v %+v", st.Watches, st.Runs)
	}
	_, text, _ := s.ask("GET", "/api/blind-spots/"+st.Watches[0].Name, "", nil)
	var r check.WatchReport
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, k := range r.Machines[0].Kinds {
		got = append(got, string(k.State))
	}
	if strings.Join(got, " ") != "seen unseen not-permitted seen" {
		t.Errorf("%v\n%s", got, text)
	}
	if code, _, _ := s.ask("GET", "/api/runs/"+st.Watches[0].Name, "", nil); code != 404 {
		t.Errorf("a look at blind spots is offered as a run: %d", code)
	}
	for _, n := range []string{"..%2fsuite", "20270102T000000Z"} {
		if code, _, _ := s.ask("GET", "/api/blind-spots/"+n, "", nil); code != 404 {
			t.Errorf("%s: %d", n, code)
		}
	}
}

func TestBlindSpotsInABrowser(t *testing.T) {
	c := browser(t)
	s := watchBench(t)
	p := c.open(s.base + "/#t=" + s.secret)
	p.heading("Almost ready")
	p.click("Blind spots")
	p.heading("Does your security software see everything?")
	p.click("Look for blind spots on 1 computer")
	p.heading("This computer is not fully watched")
	if got := p.eval("document.querySelector('.eyes[role]').getAttribute('aria-label')"); !strings.Contains(got, "temporary folders: not seen") || !strings.Contains(got, "system folders: not tried") || !strings.Contains(got, "start: seen") {
		t.Error(got)
	}
	if len(c.errs) != 0 {
		t.Errorf("errors in the browser: %q", c.errs)
	}
}

// Only a computer on which everything is known to be fine may look fine, and
// text from a machine stays text.
func TestBlindSpotsNeverLookBetter(t *testing.T) {
	c := browser(t)
	s := watchBench(t)
	rep := check.WatchReport{Schema: check.WatchSchema, Started: time.Now(), Finished: time.Now(), Approval: "Test"}
	all := []check.WatchState{check.Partly, check.Silent, check.Stopped, check.Unclear, "", "a-word-from-the-future", "constructor"}
	kinds := []check.KindState{check.Unseen, check.Lost, check.KindUnknown, check.NotPermitted, "", "future", "toString"}
	for i, st := range all {
		m := check.Watched{Target: fmt.Sprint("m", i), State: st, Detail: "<img src=x id=evil>", After: &agent.Sensors{Sensors: []agent.Sensor{{Name: "<b id=evil>", State: "future"}}}}
		for k, kind := range activity.Kinds("linux") {
			m.Kinds = append(m.Kinds, check.Kind{Kind: kind, Name: "N", State: kinds[(i+k)%len(kinds)]})
		}
		rep.Machines = append(rep.Machines, m)
	}
	rep.Machines = append(rep.Machines, check.Watched{Target: "empty", State: check.Unclear})
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Mkdir(filepath.Join(s.dir, "blind-spots"), 0o700)
	if err := os.WriteFile(filepath.Join(s.dir, "blind-spots", "20260101T000000Z.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	p := c.open(s.base + "/#t=" + s.secret)
	p.heading("Almost ready")
	p.click("Blind spots")
	p.wait(fmt.Sprintf("document.querySelectorAll('li.lane').length===%d", len(rep.Machines)))
	if got := p.eval("document.querySelectorAll('li.lane .stop.ok, li.lane .result.detected, .todo .badge.yes, #evil').length"); got != "0" {
		t.Errorf("%s marks look better than they are", got)
	}
	if got := p.eval("document.querySelector('h1').textContent"); !strings.Contains(got, "not fully watched") {
		t.Error(got)
	}
	if len(c.errs) != 0 {
		t.Errorf("errors in the browser: %q", c.errs)
	}
}
