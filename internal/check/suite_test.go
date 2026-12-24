package check

import (
	"strings"
	"testing"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/scope"
)

const goodSuite = `schema: 1
scope: s.yaml
targets: [{name: a, host_log: /x}]
siem: {files: {alerts: {file: /x}}}
wait: 1m
checks: [{drill: d, rule: r, targets: [a]}]
known_gaps: [{drill: d, reason: x, until: 2026-12-31}]
`

func TestParseSuite(t *testing.T) {
	if _, err := ParseSuite([]byte(goodSuite)); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{
		{"schema: 1", "schema: 3"}, {"scope: s.yaml", "scope: ''"}, {"wait: 1m", "wait: 9h"}, {"wait: 1m", "typo: 1m"},
		{"name: a,", "name: '-a',"}, {"host_log: /x", "host_log: /x, agent: [ssh, a]"}, {"targets: [a]", "targets: [b]"},
		{"rule: r", "rule: ''"}, {"reason: x,", ""}, {"[{name: a, host_log: /x}]", "[]"}, {"[{name: a, host_log: /x}]", "[{name: a},{name: a}]"},
		{"siem: {files: {alerts: {file: /x}}}", "siem: {}"}, {"files: {alerts: {file: /x}}", "files: {alerts: {file: /x}}, wazuh: {}"},
	} {
		if _, err := ParseSuite([]byte(strings.Replace(goodSuite, c[0], c[1], 1))); err == nil {
			t.Errorf("accepted %q", c[1])
		}
	}
}

func TestPrograms(t *testing.T) {
	got := programs([]string{
		`type=SYSCALL msg=audit(1.1:7): comm="sh" exe="/usr/bin/dash" key=(null)`,
		`type=EXECVE msg=audit(1.1:7): a0="exe=x"`,
		`type=SYSCALL msg=audit(1.1:8): comm="sh" exe="/usr/bin/dash"`,
		`type=SYSCALL msg=audit(1.1:9): comm="id" exe="/usr/bin/id"`,
	})
	if len(got) != 2 || got[0] != "/usr/bin/dash" || got[1] != "/usr/bin/id" {
		t.Errorf("%q", got)
	}
}

func TestExitCode(t *testing.T) {
	miss, open, ok := Result{Status: StatusMissed}, Result{Status: StatusInconclusive}, Result{Status: StatusDetected}
	dirty := Result{Status: StatusDetected, Attempt: &agent.Result{}}
	for i, c := range []struct {
		r    []Result
		want int
	}{
		{nil, ExitInconclusive}, {[]Result{ok}, ExitOK}, {[]Result{ok, miss}, ExitGaps}, {[]Result{open, miss}, ExitInconclusive},
		{[]Result{miss, open}, ExitInconclusive}, {[]Result{open, dirty}, ExitCleanup},
	} {
		if got := (&Report{Results: c.r}).ExitCode(); got != c.want {
			t.Errorf("%d: %d, want %d", i, got, c.want)
		}
	}
}

func FuzzParseSuite(f *testing.F) {
	f.Add([]byte(goodSuite))
	f.Fuzz(func(t *testing.T, b []byte) {
		if s, err := ParseSuite(b); err == nil && (len(s.Checks) == 0 || len(s.Targets) == 0 || s.Scope == "") {
			t.Error("accepted a suite that tests nothing")
		}
	})
}

// Each of these would silently test less than the person wrote.
func TestSuiteDoesNotDropAnything(t *testing.T) {
	for name, s := range map[string]string{
		"second document":        goodSuite + "---\nschema: 1\n",
		"target without a check": strings.Replace(goodSuite, "[{name: a, host_log: /x}]", "[{name: a}, {name: b}]", 1),
	} {
		if _, err := ParseSuite([]byte(s)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestLastWordsOfAnAgent(t *testing.T) {
	// The output ends before the reason is written, as with SSH.
	_, _, err := Probe(t.Context(), []string{"sh", "-c", "exec >&-; sleep 0.1; echo reason >&2"})
	if err == nil || !strings.Contains(err.Error(), "the agent ended: reason") {
		t.Error(err)
	}
}

func TestSystemOfATarget(t *testing.T) {
	linux, windows := &drill.Drill{ID: "l", Risk: "read-only"}, &drill.Drill{ID: "w", Risk: "read-only", Platform: drill.Windows}
	a, b := Target{Name: "a"}, Target{Name: "b", System: drill.Windows}
	for name, x := range map[string]struct {
		targets []Target
		checks  []Check
		want    string
	}{
		"each on its own system": {[]Target{a, b}, []Check{{Drill: "l", Rule: "r"}, {Drill: "w", Rule: "r"}}, ""},
		"none has the system":    {[]Target{a}, []Check{{Drill: "l", Rule: "r"}, {Drill: "w", Rule: "r"}}, "no target has that system"},
		"named, but wrong":       {[]Target{a, b}, []Check{{Drill: "l", Rule: "r", Targets: []string{"b"}}}, "has windows"},
		"one is left out":        {[]Target{a, b}, []Check{{Drill: "l", Rule: "r"}}, "would not be tested"},
	} {
		r := &Runner{Suite: &Suite{Targets: x.targets, Checks: x.checks}, Drills: []*drill.Drill{linux, windows}, Scope: &scope.Scope{Risk: []string{"read-only"}, Drills: []scope.Pin{{ID: "l", SHA256: ""}, {ID: "w", SHA256: ""}}}}
		err := r.CheckDrills()
		if x.want == "" && err != nil || x.want != "" && (err == nil || !strings.Contains(err.Error(), x.want)) {
			t.Errorf("%s: %v", name, err)
		}
	}
	s := &session{hello: agent.Hello{OS: "windows", Hostname: "a"}}
	if err := new(Runner).admit(a, s); err == nil || !strings.Contains(err.Error(), "it has windows") {
		t.Errorf("another system than in the suite was accepted: %v", err)
	}
}
