//go:build linux

package ui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/history"
)

// The demo has no program behind it, so it brings the list of methods along.
// PROVEFIRE_UPDATE=1 writes it again after a new version of ATT&CK.
func TestDemoHasTheSameMethods(t *testing.T) {
	want, err := json.Marshal(history.Coverage(nil, &check.Suite{Targets: []check.Target{{Name: "a"}}}, nil))
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join("web", "demo-attack.json")
	if os.Getenv("PROVEFIRE_UPDATE") != "" {
		if err := os.WriteFile(p, want, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := os.ReadFile(p); err != nil || string(got) != string(want) {
		t.Errorf("%s is not up to date: %v", p, err)
	}
}

// Only an alarm that is known to work may look like it on these pages.
func TestHistoryAndCoverageInABrowser(t *testing.T) {
	c := browser(t)
	s := bench(t, loudAndSilent)
	p := c.open(s.base + "/#t=" + s.secret)
	p.heading("Almost ready")
	p.click("History")
	p.heading("History")
	_ = os.Mkdir(filepath.Join(s.dir, "results"), 0o700)
	write := func(day int, statuses ...check.Status) {
		start := time.Date(2026, 1, day, 9, 0, 0, 0, time.UTC)
		rep := check.Report{Schema: 1, Started: start}
		for i, st := range statuses {
			rep.Results = append(rep.Results, check.Result{Target: "here", Drill: "placeholder", Name: "<b id=evil>N</b>", Techniques: []string{"T1082"}, Variant: []string{"loud", "silent"}[i], Rule: "R", Status: st})
		}
		b, _ := json.Marshal(rep)
		if err := os.WriteFile(filepath.Join(s.dir, "results", start.Format("20060102T150405Z")+".json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(1, check.StatusDetected, check.StatusDetected)
	write(2, "constructor", check.StatusInconclusive)
	p.eval("show = 0; location.reload()")
	p.wait("document.querySelectorAll('li.lane').length===2")
	if got := p.eval("[...document.querySelectorAll('li.lane')].map((x)=>[...x.querySelectorAll('.stop')].map((s)=>s.className).join()+x.querySelector('.result').textContent).join('|')"); strings.Count(got, "stop ok,stop unk") != 2 || strings.Count(got, "No clear answer since 2") != 2 {
		t.Error(got)
	}
	p.click("Coverage")
	p.heading("No attack method has a proven alarm yet")
	if got := p.eval("[document.querySelectorAll('.board .tiles .unclear').length,document.querySelectorAll('.board .tiles .working').length,document.querySelectorAll('#evil').length].join()"); got != "1,0,0" {
		t.Error(got)
	}
	write(3, check.StatusDetected, check.StatusDetected)
	p.eval("location.reload()")
	p.wait("document.querySelector('h1').textContent.startsWith('Working alarms for 1 of ')")
	if len(c.errs) != 0 {
		t.Errorf("errors in the browser: %q", c.errs)
	}
}
