//go:build linux

package ui

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/daily"
)

// calendar is a planner that changes nothing on this computer.
type calendar struct{ plan daily.Plan }

func (c *calendar) planner() daily.Planner {
	return daily.Planner{Set: func(_, suite, at string) error { c.plan = daily.Plan{On: true, At: at, Suite: suite}; return nil },
		Off: func() error { c.plan = daily.Plan{}; return nil }, Look: func() (daily.Plan, error) { return c.plan, nil }}
}

func TestDaily(t *testing.T) {
	c := &calendar{}
	dir := t.TempDir()
	first := bench(t, loudAndSilent) // only for its files
	for _, n := range []string{"suite.yaml", "scope.yaml", "drill.yaml"} {
		b, err := os.ReadFile(filepath.Join(first.dir, n))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	suite := filepath.Join(dir, "suite.yaml")
	s := serve(t, Options{Suite: suite, Self: []string{"provefire", "agent"}, Planner: c.planner()})
	look := func() (d dailyJSON) {
		code, text, _ := s.ask("GET", "/api/daily", "", nil)
		if err := json.Unmarshal([]byte(text), &d); code != 200 || err != nil {
			t.Fatal(code, text, err)
		}
		return d
	}
	if d := look(); d.Plan.On || len(d.Missing) != 0 {
		t.Errorf("%+v", d)
	}
	const hook = "https://hooks.slack.com/services/T0/B0/verysecret"
	in := dailyIn{At: "06:30", Slack: true, Webhook: hook, Plan: s.state().Plan, Email: &emailJSON{Server: "smtp.example.com:587", From: "a@example.com", To: "b@example.com, c@example.com", User: "u", Password: "alsosecret"}}
	for name, change := range map[string]func(*dailyIn){
		"no yes to keeping secrets": func(*dailyIn) {},
		"another site":              func(x *dailyIn) { x.Keep, x.Webhook = true, "https://evil.example/services/x" },
		"no password":               func(x *dailyIn) { x.Keep = true; e := *x.Email; e.Password = ""; x.Email = &e },
		"an old page":               func(x *dailyIn) { x.Keep, x.Plan = true, "old" },
	} {
		x := in
		change(&x)
		if code, _ := s.post("daily", x, nil); code == 200 || c.plan.On {
			t.Errorf("%s was accepted", name)
		}
	}
	if b, _ := os.ReadFile(suite); strings.Contains(string(b), "notify") {
		t.Error("a refused change was written")
	}
	in.Keep = true
	if code, text := s.post("daily", in, nil); code != 200 {
		t.Fatal(code, text)
	}
	d := look()
	if !d.Plan.On || d.Plan.At != "06:30" || c.plan.Suite != suite || !d.Slack || d.Email.To != "b@example.com, c@example.com" || len(d.Missing) != 0 || len(d.Keeps) != 2 {
		t.Errorf("%+v", d)
	}
	b, _ := os.ReadFile(suite)
	_, text, _ := s.ask("GET", "/api/daily", "", nil)
	if strings.Contains(string(b)+text, "secret") || strings.Contains(string(b), "checks: []") {
		t.Errorf("a secret in the suite or in the answer:\n%s\n%s", b, text)
	}
	// The next change keeps what was not typed again.
	in = dailyIn{At: "07:30", Slack: true, Keep: true, Plan: s.state().Plan}
	if code, text := s.post("daily", in, nil); code != 200 {
		t.Fatal(code, text)
	}
	kept, err := daily.LoadSecrets(dir)
	if err != nil || len(kept) != 1 || kept[slackEnv].Value != hook {
		t.Errorf("%+v %v", kept, err)
	}
	if code, text := s.post("daily/off", nothing{}, nil); code != 200 || c.plan.On {
		t.Error(code, text)
	}
	if _, err := os.Stat(filepath.Join(dir, "secrets.json")); err == nil {
		t.Error("the secrets are still kept")
	}
	// Other settings on the same computer are not touched.
	c.plan = daily.Plan{On: true, At: "01:00", Suite: "/other/suite.yaml"}
	if code, _ := s.post("daily/off", nothing{}, nil); code == 200 || !c.plan.On {
		t.Error("the plan of other settings was taken back")
	}
	if d := look(); d.Plan.On || !d.Other {
		t.Errorf("%+v", d)
	}
}

func TestDailyInABrowser(t *testing.T) {
	c, b := &calendar{}, browser(t)
	s := benchWith(t, loudAndSilent, Options{Planner: c.planner()})
	p := b.open(s.base + "/#t=" + s.secret)
	p.heading("Almost ready")
	p.click("Daily check")
	p.heading("No daily check is planned")
	p.eval("document.getElementById('d-keep').click()")
	p.click("Start the daily check")
	p.heading("Checked every day at 07:00")
	p.click("Stop the daily check")
	p.heading("No daily check is planned")
	if len(b.errs) != 0 {
		t.Errorf("errors in the browser: %q", b.errs)
	}
}
