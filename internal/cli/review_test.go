//go:build linux

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/report"
)

// A suite that names a place of delivery wants to know whether the alert got
// there. If that place cannot be read, nobody knows.
func TestUnreadableDeliveryIsNotAPass(t *testing.T) {
	l := newLab(t)
	l.suite += "delivery: {file: /no/such/file}\n"
	code, r := l.report()
	if r.Results[0].Status != check.StatusInconclusive || code != check.ExitInconclusive {
		t.Errorf("exit %d, %s: %s", code, r.Results[0].Status, report.Reason(r.Results[0]))
	}
}

// Tickets and mails come later than the alert. The wait is for both.
func TestDeliveryMayComeLater(t *testing.T) {
	l := newLab(t)
	late := filepath.Join(l.dir, "tickets")
	l.drill = strings.Replace(l.drill, l.alerts+`']}`, l.alerts+`; echo "{\"cwd\":\"$PWD\"}" > `+late+`.soon']}`, 1)
	// Only the attack that raises an alert, so that nothing else uses up the wait.
	l.drill, _, _ = strings.Cut(l.drill, "  - {id: silent")
	_ = os.WriteFile(late, nil, 0o600)
	l.suite = strings.Replace(l.suite, "wait: 300ms", "wait: 1500ms", 1) + "delivery: {file: " + late + "}\n"
	go func() {
		for range 200 {
			time.Sleep(20 * time.Millisecond)
			if b, err := os.ReadFile(late + ".soon"); err == nil && len(b) > 0 {
				time.Sleep(500 * time.Millisecond)
				_ = os.WriteFile(late, b, 0o600)
				return
			}
		}
	}()
	if _, r := l.report(); r.Results[0].Status != check.StatusDetected {
		t.Errorf("%s: %s", r.Results[0].Status, report.Reason(r.Results[0]))
	}
}

// Nothing shows that the rule R2 exists, so its silence proves nothing.
func TestSilenceOfAnUnknownRuleIsNotQuiet(t *testing.T) {
	l := newLab(t)
	l.suite = strings.Replace(l.suite, "rule: R}", "rule: R2}", 1)
	l.suite = strings.Replace(l.suite, "siem: {files: {alerts: {file: "+l.alerts+"}}}", "siem: {files: {alerts: {file: "+l.alerts+"}, events: {file: "+l.log+"}}}", 1)
	l.drill = strings.Replace(l.drill, l.near, `[sh, -c, 'echo "{\"cwd\":\"$PWD\"}" >> `+l.log+`']`, 1)
	if _, r := l.report(); r.Results[2].Status != check.StatusInconclusive {
		t.Errorf("%s: %s", r.Results[2].Status, report.Reason(r.Results[2]))
	}
}

// An accepted miss of the attacks does not accept a false alarm.
func TestKnownGapDoesNotHideAFalseAlarm(t *testing.T) {
	l := newLab(t)
	l.drill = strings.Replace(l.drill, l.near, `[sh, -c, 'echo "{\"rule\":\"R\",\"cwd\":\"$PWD\"}" >> `+l.alerts+`']`, 1)
	l.suite += "known_gaps: [{drill: placeholder, reason: planned, until: " + time.Now().UTC().Format(time.DateOnly) + "}]\n"
	if code, r := l.report(); code != check.ExitGaps {
		t.Errorf("exit %d, %+v", code, r.Results[2])
	}
}

// doctor says that it checks the permission.
func TestDoctorChecksThePermission(t *testing.T) {
	host, _ := os.Hostname()
	for name, change := range map[string]func(*lab){
		"not pinned": func(l *lab) { l.scope = strings.Replace(l.scope, "@", strings.Repeat("1", 64), 1) },
		"expired": func(l *lab) {
			l.scope = strings.NewReplacer(time.Now().AddDate(0, 0, 1).Format(time.DateOnly), "2020-01-02", time.Now().AddDate(0, 0, -1).Format(time.DateOnly), "2020-01-01").Replace(l.scope)
		},
		"no such drill": func(l *lab) { l.suite = strings.Replace(l.suite, "drill: placeholder", "drill: other", 1) },
		"other machine": func(l *lab) { l.scope = strings.Replace(l.scope, fmt.Sprintf("%q", host), "other-host", 1) },
	} {
		l := newLab(t)
		change(l)
		if code, out, _ := l.run("doctor", filepath.Join(l.dir, "suite.yaml")); code != check.ExitInconclusive || !strings.Contains(out, "PROBLEM") {
			t.Errorf("%s: exit %d\n%s", name, code, out)
		}
	}
}

// A person approves what plan shows, so it must show all that will happen.
func TestPlanShowsEverything(t *testing.T) {
	l := newLab(t)
	l.drill = strings.Replace(l.drill, "{id: loud, change: none,", "{id: loud, change: none, env: [HIDDEN_ENV=1], prepare: [[write, '{work}/hidden-file', hidden-text]],", 1)
	_, out, errOut := l.run("plan", filepath.Join(l.dir, "suite.yaml"))
	for _, want := range []string{"HIDDEN_ENV=1", "hidden-file", "hidden-text", "on here"} {
		if !strings.Contains(out, want) {
			t.Errorf("plan does not show %s\n%s%s", want, out, errOut)
		}
	}
}

// The docs say that relative paths start at the folder of the suite.
func TestRelativePaths(t *testing.T) {
	l := newLab(t)
	l.suite = strings.Replace(l.suite, "alerts: {file: "+l.alerts+"}", "alerts: {file: alerts}", 1)
	if _, r := l.report(); r.Results[0].Status != check.StatusDetected {
		t.Errorf("%s: %s", r.Results[0].Status, report.Reason(r.Results[0]))
	}
}

// A long run must not end with a report that cannot be written.
func TestReportFolderIsCheckedFirst(t *testing.T) {
	l := newLab(t)
	code, _, _ := l.run("run", "-o", "json=/no/such/folder/r.json", filepath.Join(l.dir, "suite.yaml"))
	if b, _ := os.ReadFile(l.alerts); code != check.ExitUsage || len(b) != 0 {
		t.Errorf("exit %d, and the drill wrote %q", code, b)
	}
}

// diff reads files that somebody else can have written.
func TestDiffEscapes(t *testing.T) {
	l := newLab(t)
	_, r := l.report()
	p := filepath.Join(l.dir, "before")
	r.Results[0].Status, r.Results[1].Status = "\x1b[31mx", "\x1b[31mx"
	b, _ := json.Marshal(r)
	_ = os.WriteFile(p, b, 0o600)
	if _, out, _ := l.run("diff", p, filepath.Join(l.dir, "r.json")); strings.Contains(out, "\x1b") {
		t.Errorf("%q", out)
	}
}

// An agent that stops answering, as behind a dead network, must not hold the
// run for ever.
func TestAgentThatHangs(t *testing.T) {
	l := newLab(t)
	hello := `{"protocol":` + strconv.Itoa(agent.Protocol) + `,"hostname":"` + func() string { h, _ := os.Hostname(); return h }() + `","time":"` + time.Now().UTC().Format(time.RFC3339) + `"}`
	l.suite = strings.Replace(l.suite, "{name: here, host_log: "+l.log+"}", "{name: here, agent: [sh, -c, 'echo ''"+hello+"''; exec sleep 600']}", 1)
	l.drill = strings.ReplaceAll(l.drill, "{id: ", "{timeout: 100ms, id: ")
	defer func(d time.Duration) { check.AnswerMargin = d }(check.AnswerMargin)
	check.AnswerMargin = 300 * time.Millisecond
	done := make(chan int, 1)
	go func() { code, _ := l.report(); done <- code }()
	select {
	case code := <-done:
		if code != check.ExitInconclusive {
			t.Errorf("exit %d", code)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("still waiting")
	}
}

func TestImportAtomic(t *testing.T) {
	l := newLab(t)
	atomics, out := filepath.Join(l.dir, "atomics", "T1082"), filepath.Join(l.dir, "out")
	for _, d := range []string{atomics, out} {
		_ = os.MkdirAll(d, 0o700)
	}
	text := `attack_technique: T1082
atomic_tests:
- {name: Placeholder, auto_generated_guid: 00000000-0000-0000-0000-000000000001, description: d, supported_platforms: [linux], executor: {name: sh, command: "true"}}
- {name: Root, auto_generated_guid: 00000000-0000-0000-0000-000000000002, description: d, supported_platforms: [linux], executor: {name: sh, command: "true", elevation_required: true}}
`
	_ = os.WriteFile(filepath.Join(atomics, "T1082.yaml"), []byte(text), 0o600)
	args := []string{"import-atomic", filepath.Dir(atomics), out, "00000000-0000-0000-0000-000000000001"}
	if code, got, errOut := l.run(args...); code != 0 || !strings.Contains(got, "written") {
		t.Errorf("exit %d\n%s%s", code, got, errOut)
	}
	if code, _, _ := l.run(args...); code != check.ExitUsage {
		t.Errorf("exit %d: an existing file, which can be approved already, was replaced", code)
	}
	args[3] = "00000000-0000-0000-0000-000000000002"
	if code, got, _ := l.run(args...); code != check.ExitGaps || !strings.Contains(got, "refused") {
		t.Errorf("exit %d\n%s", code, got)
	}
}
