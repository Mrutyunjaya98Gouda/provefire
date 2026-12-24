//go:build linux

package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
)

// The test binary is also the agent.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == "activity" {
		os.Exit(activityWithSensor())
	}
	if root := os.Getenv("PROVEFIRE_TEST_ROOT"); root != "" && len(os.Args) > 1 && os.Args[1] == "agent" {
		o := agent.Options{Version: "test", Root: root, AllowCustom: true}
		for i, a := range os.Args {
			if a == "--host-log" {
				o.HostLog = os.Args[i+1]
			}
		}
		if err := agent.Serve(context.Background(), os.Stdin, os.Stdout, o); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	os.Exit(m.Run())
}

// bench is a server whose alarm system is a file. The placeholder command
// writes into that file itself, which stands in for a sensor and a rule.
func bench(t *testing.T, attack string) *started {
	t.Helper()
	return benchWith(t, attack, Options{})
}

func benchWith(t *testing.T, attack string, o Options) *started {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"root/tmp", "root/var/tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PROVEFIRE_TEST_ROOT", filepath.Join(dir, "root"))
	host, _ := os.Hostname()
	day := func(n int) string { return time.Now().AddDate(0, 0, n).Format(time.DateOnly) }
	for name, text := range map[string]string{
		"alerts": "", "log": "",
		"drill.yaml": "schema: 1\nid: placeholder\nname: Placeholder\ntechniques: [T1059]\ntactic: execution\nrisk: workspace\nwhy: Tests ProveFire itself.\nsafe: Writes into a file of the test.\nattack:\n" + strings.ReplaceAll(attack, "@", dir),
		"scope.yaml": fmt.Sprintf("schema: 1\nowner: Test\napproved_by: Test\napproved: %s\nexpires: %s\nhosts: [{hostname: %q}]\nrisk: [workspace]\ndrills: []\n", day(-1), day(1), host),
		"suite.yaml": fmt.Sprintf("schema: 1\nscope: scope.yaml\ndrills: [drill.yaml]\ntargets: [{name: here, host_log: %s/log}]\nsiem: {files: {alerts: {file: %s/alerts}}}\nwait: 300ms\nchecks: [{drill: placeholder, rule: R}]\n", dir, dir),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	o.Suite, o.Self, o.Local = filepath.Join(dir, "suite.yaml"), []string{os.Args[0], "agent"}, true
	return serve(t, o)
}

const loudAndSilent = `  - {id: loud, change: none, run: [sh, -c, 'echo "{\"rule\":\"R\",\"cwd\":\"$PWD\"}" >> @/alerts']}
  - {id: silent, change: omission, run: [sh, -c, 'echo "$PWD" >> @/log']}
`

func (s *started) ended() progressJSON {
	s.t.Helper()
	for range 300 {
		_, text, _ := s.ask("GET", "/api/run", "", nil)
		var p progressJSON
		if err := json.Unmarshal([]byte(text), &p); err != nil {
			s.t.Fatal(err)
		}
		if !p.Running {
			return p
		}
		time.Sleep(50 * time.Millisecond)
	}
	s.t.Fatal("the check does not end")
	return progressJSON{}
}

func (s *started) begin() {
	s.t.Helper()
	if code, text := s.post("approve", approveIn{"placeholder", s.test("placeholder").SHA256}, nil); code != 200 {
		s.t.Fatal(text)
	}
	if code, text := s.post("run", startIn{[]string{"placeholder"}, s.state().Plan}, nil); code != 200 {
		s.t.Fatal(text)
	}
}

func TestRunThroughThePage(t *testing.T) {
	s := bench(t, loudAndSilent)
	if code, text := s.post("run", startIn{[]string{"placeholder"}, s.state().Plan}, nil); code != 400 || !strings.Contains(text, "not approved") {
		t.Fatalf("%d %s", code, text)
	}
	if b, _ := os.ReadFile(filepath.Join(s.dir, "alerts")); len(b) != 0 {
		t.Fatal("a test ran that nobody approved")
	}
	s.begin()
	if p := s.ended(); p.Error != "" {
		t.Fatal(p.Error)
	}
	runs := s.state().Runs
	if len(runs) != 1 || runs[0].Summary != "1 went off, 1 did not, 0 without a clear answer" {
		t.Fatalf("%+v", runs)
	}
	_, text, _ := s.ask("GET", "/api/runs/"+runs[0].Name, "", nil)
	var r check.Report
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		t.Fatal(err)
	}
	var got []check.Status
	for _, x := range r.Results {
		got = append(got, x.Status)
	}
	if !slices.Equal(got, []check.Status{check.StatusDetected, check.StatusMissed}) {
		t.Errorf("%v\n%s", got, text)
	}
}

func TestStopAndClose(t *testing.T) {
	const slow = "  - {id: slow, change: none, run: [sh, -c, 'echo $PWD > @/started; exec sleep 30']}\n"
	for _, how := range []string{"stop", "quit"} {
		t.Run(how, func(t *testing.T) {
			s := bench(t, slow)
			s.begin()
			var folder string
			for range 100 {
				if b, _ := os.ReadFile(filepath.Join(s.dir, "started")); len(b) > 1 {
					folder = strings.TrimSpace(string(b))
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if folder == "" {
				t.Fatal("the test did not start")
			}
			// Nothing changes and no second check starts while one is running.
			for _, x := range []struct {
				path string
				in   any
			}{{"run", startIn{[]string{"placeholder"}, s.state().Plan}}, {"revoke", testIn{"placeholder"}}} {
				if code, _ := s.post(x.path, x.in, nil); code != 409 {
					t.Errorf("%s during a check: %d", x.path, code)
				}
			}
			begin := time.Now()
			if code, text := s.post(how, nothing{}, nil); code != 200 {
				t.Fatal(text)
			}
			if how == "stop" {
				if p := s.ended(); !strings.Contains(p.Error, "stopped") {
					t.Errorf("%+v", p)
				}
				for _, r := range s.state().Runs {
					if !strings.HasPrefix(r.Summary, "0 went off, 0 did not") {
						t.Errorf("a stopped check looks like an answer: %+v", r)
					}
				}
			} else {
				err := <-s.done
				s.done <- err
			}
			if d := time.Since(begin); d > 15*time.Second {
				t.Errorf("it took %v", d)
			}
			if _, err := os.Stat(folder); !os.IsNotExist(err) {
				t.Errorf("the test's folder stays behind: %v", err)
			}
		})
	}
}
