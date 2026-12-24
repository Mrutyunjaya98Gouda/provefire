//go:build linux

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/activity"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
)

// activityWithSensor performs an activity and stands in for a sensor. The file
// "sees" of the lab names the kinds that this sensor reports, and "logs" those
// that the machine writes down. The event about the program itself always comes,
// because a real sensor has that too.
func activityWithSensor() int {
	token := os.Getenv("PROVEFIRE_TOKEN")
	code := Main(Env{Args: os.Args[1:], Out: os.Stdout, Err: os.Stderr, Getenv: os.Getenv, Version: "test"})
	if os.Args[2] == "connect" {
		return code
	}
	work, _ := os.Getwd()
	dir := filepath.Join(work, "../../../..")
	for list, out := range map[string]string{"sees": "events", "logs": "log"} {
		kinds, _ := os.ReadFile(filepath.Join(dir, list))
		f, err := os.OpenFile(filepath.Join(dir, out), os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			return 1
		}
		fmt.Fprintf(f, "{\"cwd\":%q,\"args\":\"activity %s\"}\n", work, os.Args[2])
		if strings.Contains(" "+string(kinds)+" ", " "+os.Args[2]+" ") {
			fmt.Fprintf(f, "{\"cwd\":%q,\"what\":%q}\n", work, activity.Trace(os.Args[2], token))
		}
		f.Close()
	}
	return code
}

// sight makes a lab whose sensor sees and logs some kinds of activity.
func sight(t *testing.T, sees, logs string) *lab {
	l := newLab(t)
	l.suite = strings.Replace(l.suite, "{alerts: {file: "+l.alerts+"}}", "{alerts: {file: "+l.alerts+"}, events: {file: "+filepath.Join(l.dir, "events")+"}}", 1)
	l.scope = strings.Replace(l.scope, "[workspace]", "[read-only, workspace]", 1)
	for name, text := range map[string]string{"sees": sees, "logs": logs, "events": ""} {
		if err := os.WriteFile(filepath.Join(l.dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

func (l *lab) look() (int, check.Watched, string) {
	l.t.Helper()
	p := filepath.Join(l.dir, "w.json")
	code, out, errOut := l.run("blind-spots", "-json", p, filepath.Join(l.dir, "suite.yaml"))
	b, err := os.ReadFile(p)
	if err != nil {
		l.t.Fatalf("%v\n%s%s", err, out, errOut)
	}
	var r check.WatchReport
	if err := json.Unmarshal(b, &r); err != nil || len(r.Machines) != 1 || r.Schema != check.WatchSchema {
		l.t.Fatal(err, string(b))
	}
	if left := append(glob(l.dir, "root/tmp/*/*"), glob(l.dir, "root/var/tmp/*/*")...); len(left) != 0 {
		l.t.Errorf("left behind: %v", left)
	}
	return code, r.Machines[0], out
}

func states(m check.Watched) string {
	var s []string
	for _, k := range m.Kinds {
		s = append(s, string(k.State))
	}
	return strings.Join(s, " ")
}

func TestBlindSpots(t *testing.T) {
	// A sensor that really runs on this machine and is broken would change the
	// answer, so only the kinds are compared where that matters.
	for name, c := range map[string]struct {
		sees, logs, want string
		state            check.WatchState
	}{
		"all":            {"program file network", "program file network", "seen seen not-permitted seen", check.Watching},
		"no file":        {"program network", "program network", "seen unseen not-permitted seen", check.Partly},
		"file not sent":  {"program network", "program file network", "seen lost not-permitted seen", check.Partly},
		"nothing sent":   {"", "program file network", "lost lost not-permitted lost", check.Silent},
		"nothing at all": {"", "", "unseen unseen not-permitted unseen", check.Silent},
	} {
		t.Run(name, func(t *testing.T) {
			code, m, out := sight(t, c.sees, c.logs).look()
			if got := states(m); got != c.want {
				t.Errorf("%s, want %s\n%s", got, c.want, out)
			}
			if m.State != c.state && m.State != check.Stopped {
				t.Errorf("%s, want %s\n%s", m.State, c.state, out)
			}
			if (code == check.ExitOK) != (m.State == check.Watching) {
				t.Errorf("exit %d for %s", code, m.State)
			}
			if !strings.Contains(out, "Never tried: signing in") {
				t.Error("the text does not say what was not tried")
			}
		})
	}
}

func TestBlindSpotsNeedPermission(t *testing.T) {
	l := sight(t, "program file network", "")
	l.scope = strings.Replace(l.scope, `hostname: "`, `hostname: "not-`, 1)
	code, m, _ := l.look()
	if code != check.ExitInconclusive || m.State != check.Unclear || !strings.Contains(m.Error, "not in the scope") {
		t.Errorf("%d %+v", code, m)
	}
	if b, _ := os.ReadFile(filepath.Join(l.dir, "events")); len(b) != 0 {
		t.Error("something ran without permission")
	}
}

func TestExpectedSensorThatIsMissing(t *testing.T) {
	l := sight(t, "program file network", "")
	l.suite = strings.Replace(l.suite, "name: here,", "name: here, sensors: [no-such-sensor],", 1)
	code, m, out := l.look()
	if code != check.ExitGaps || m.State != check.Stopped || !strings.Contains(m.Detail, "no-such-sensor") {
		t.Errorf("%d %s\n%s", code, m.State, out)
	}
}

// The gap is accepted, but the machine is still not called good.
func TestAcceptedBlindSpot(t *testing.T) {
	l := sight(t, "program network", "program network")
	l.suite += "known_gaps: [{drill: watch-file, reason: busy build server, until: 2099-01-01}]\n"
	code, m, out := l.look()
	if m.State == check.Watching || m.State == check.Partly && code != check.ExitOK || !strings.Contains(out, "known gap: busy build server") {
		t.Errorf("%d %s\n%s", code, m.State, out)
	}
}

func TestBlindSpotsWithoutAnswers(t *testing.T) {
	l := sight(t, "program file network", "program file network")
	l.suite = strings.Replace(l.suite, filepath.Join(l.dir, "events"), filepath.Join(l.dir, "missing", "x"), 1)
	code, m, _ := l.look()
	if code == check.ExitOK || m.State == check.Watching || states(m) != "unknown unknown not-permitted unknown" {
		t.Errorf("%d %s %s", code, m.State, states(m))
	}
}

// A report about blind spots says nothing about alarms, so "diff" refuses it.
func TestDiffRefusesBlindSpots(t *testing.T) {
	l := sight(t, "program file network", "")
	l.look()
	p := filepath.Join(l.dir, "w.json")
	if code, _, _ := l.run("diff", p, p); code != check.ExitUsage {
		t.Errorf("exit %d", code)
	}
}

func TestActivityNeedsAToken(t *testing.T) {
	if code := Main(Env{Args: []string{"activity", "file"}, Out: os.Stdout, Err: os.Stderr, Getenv: func(string) string { return "" }}); code != check.ExitUsage {
		t.Errorf("exit %d", code)
	}
}

func glob(dir, pattern string) []string {
	out, _ := filepath.Glob(filepath.Join(dir, pattern))
	return out
}
