package check

import (
	"strings"
	"testing"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/agent"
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
