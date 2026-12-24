//go:build linux

package cli

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Mrutyunjaya98Gouda/provefire/internal/check"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/drill"
	"github.com/Mrutyunjaya98Gouda/provefire/internal/report"
)

// The test binary is also the agent.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "activity" {
		os.Exit(activityWithSensor())
	}
	if root := os.Getenv("PROVEFIRE_TEST_ROOT"); root != "" && len(os.Args) > 1 && os.Args[1] == "agent" {
		os.Exit(Main(Env{Args: os.Args[1:], In: os.Stdin, Out: os.Stdout, Err: os.Stderr, Getenv: os.Getenv, Version: "test", Root: root}))
	}
	os.Exit(m.Run())
}

type lab struct {
	t                *testing.T
	dir, alerts, log string
	// drill, scope and suite are the texts of the three files.
	drill, scope, suite string
	// near is the command of the look-alike. The log sees it, the rule does not
	// notice it.
	near string
}

// newLab builds a pipeline out of files. The placeholder command writes its
// token to the alert file itself, which stands in for a sensor and a rule.
func newLab(t *testing.T) *lab {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"root/tmp", "root/var/tmp"} {
		_ = os.MkdirAll(filepath.Join(dir, d), 0o755)
	}
	t.Setenv("PROVEFIRE_TEST_ROOT", filepath.Join(dir, "root"))
	l := &lab{t: t, dir: dir, alerts: filepath.Join(dir, "alerts"), log: filepath.Join(dir, "log")}
	_ = os.WriteFile(l.alerts, nil, 0o600)
	_ = os.WriteFile(l.log, nil, 0o600)
	host, _ := os.Hostname()
	l.near = `[sh, -c, 'echo "near $PWD" >> ` + l.log + `']`
	l.drill = `schema: 1
id: placeholder
name: Placeholder
techniques: [T1059]
tactic: execution
risk: workspace
why: Tests ProveFire itself.
safe: Writes one line into a file of the test.
attack:
  - {id: loud, change: none, run: [sh, -c, 'echo "{\"rule\":\"R\",\"cwd\":\"$PWD\"}" >> ` + l.alerts + `']}
  - {id: silent, change: omission, run: [sh, -c, 'echo "$PWD" >> ` + l.log + `']}
lookalike:
  - {id: near, run: ` + l.near + `}
`
	l.scope = fmt.Sprintf(`schema: 1
owner: Test
approved_by: Test
approved: %s
expires: %s
hosts: [{hostname: %q}]
risk: [workspace]
drills: [{id: placeholder, sha256: "@"}]
`, time.Now().AddDate(0, 0, -1).Format(time.DateOnly), time.Now().AddDate(0, 0, 1).Format(time.DateOnly), host)
	l.suite = `schema: 1
scope: scope.yaml
drills: [drill.yaml]
targets: [{name: here, host_log: ` + l.log + `}]
siem: {files: {alerts: {file: ` + l.alerts + `}}}
wait: 300ms
checks: [{drill: placeholder, rule: R}]
`
	return l
}

func (l *lab) run(args ...string) (int, string, string) {
	l.t.Helper()
	d, err := drill.Parse([]byte(l.drill))
	digest := strings.Repeat("0", 64)
	if err == nil {
		digest = d.Digest
	}
	for name, text := range map[string]string{"drill.yaml": l.drill, "suite.yaml": l.suite, "scope.yaml": strings.Replace(l.scope, "@", digest, 1)} {
		if err := os.WriteFile(filepath.Join(l.dir, name), []byte(text), 0o600); err != nil {
			l.t.Fatal(err)
		}
	}
	var out, errOut bytes.Buffer
	code := Main(Env{Args: args, In: strings.NewReader(""), Out: &out, Err: &errOut, Getenv: os.Getenv, Version: "test",
		Self: os.Args[0], Root: filepath.Join(l.dir, "root")})
	return code, out.String(), errOut.String()
}

func (l *lab) report() (int, *check.Report) {
	l.t.Helper()
	p := filepath.Join(l.dir, "r.json")
	code, out, errOut := l.run("run", "-o", "json="+p, filepath.Join(l.dir, "suite.yaml"))
	b, err := os.ReadFile(p)
	if err != nil {
		l.t.Fatalf("%v\n%s%s", err, out, errOut)
	}
	var r check.Report
	if err := json.Unmarshal(b, &r); err != nil {
		l.t.Fatal(err)
	}
	return code, &r
}

func TestRunEndToEnd(t *testing.T) {
	l := newLab(t)
	code, r := l.report()
	if len(r.Results) != 3 || code != check.ExitGaps {
		t.Fatalf("exit %d, %+v", code, r)
	}
	want := []check.Status{check.StatusDetected, check.StatusMissed, check.StatusQuiet}
	for i, w := range want {
		if r.Results[i].Status != w {
			t.Errorf("%s: %s, want %s. %s", r.Results[i].Variant, r.Results[i].Status, w, report.Reason(r.Results[i]))
		}
	}
	if d := r.Results[1].Diagnosis; d.Cause != check.Alerted || len(d.Suspects) == 0 {
		t.Errorf("%+v", d)
	}
	if left, _ := filepath.Glob(filepath.Join(l.dir, "root", "tmp", "*", "*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	if st, _ := os.Stat(filepath.Join(l.dir, "r.json")); st.Mode().Perm() != 0o600 {
		t.Errorf("the report can be read by others: %v", st.Mode())
	}
}

func TestKnownGap(t *testing.T) {
	l := newLab(t)
	for days, want := range map[int]int{0: check.ExitOK, -1: check.ExitGaps} {
		save := l.suite
		l.suite += "known_gaps: [{drill: placeholder, variant: silent, reason: planned, until: " + time.Now().UTC().AddDate(0, 0, days).Format(time.DateOnly) + "}]\n"
		if code, _ := l.report(); code != want {
			t.Errorf("%d days: exit %d, want %d", days, code, want)
		}
		l.suite = save
	}
}

func TestFalseAlarm(t *testing.T) {
	l := newLab(t)
	l.drill = strings.Replace(l.drill, l.near, `[sh, -c, 'echo "{\"rule\":\"R\",\"cwd\":\"$PWD\"}" >> `+l.alerts+`']`, 1)
	if _, r := l.report(); r.Results[2].Status != check.StatusFalseAlarm {
		t.Errorf("%+v", r.Results[2])
	}
}

// Each of these must stop before anything runs.
func TestNothingRunsWithoutPermission(t *testing.T) {
	host, _ := os.Hostname()
	for name, change := range map[string]func(*lab){
		"other machine":    func(l *lab) { l.scope = strings.Replace(l.scope, fmt.Sprintf("%q", host), "other-host", 1) },
		"other machine id": func(l *lab) { l.scope = strings.Replace(l.scope, "hosts: [{", "hosts: [{machine_id: other, ", 1) },
		"expired": func(l *lab) {
			l.scope = strings.NewReplacer(time.Now().AddDate(0, 0, 1).Format(time.DateOnly), "2020-01-02", time.Now().AddDate(0, 0, -1).Format(time.DateOnly), "2020-01-01").Replace(l.scope)
		},
		"drill not pinned":  func(l *lab) { l.scope = strings.Replace(l.scope, "@", strings.Repeat("1", 64), 1) },
		"risk not allowed":  func(l *lab) { l.scope = strings.Replace(l.scope, "risk: [workspace]", "risk: [read-only]", 1) },
		"no scope":          func(l *lab) { l.suite = strings.Replace(l.suite, "scope.yaml", "none.yaml", 1) },
		"unknown drill":     func(l *lab) { l.suite = strings.Replace(l.suite, "drill: placeholder", "drill: other", 1) },
		"agent not started": func(l *lab) { l.suite = strings.Replace(l.suite, "host_log: "+l.log, "agent: [/no/such]", 1) },
		"agent is no agent": func(l *lab) { l.suite = strings.Replace(l.suite, "host_log: "+l.log, "agent: [echo, hello]", 1) },
	} {
		t.Run(name, func(t *testing.T) {
			l := newLab(t)
			change(l)
			code, out, _ := l.run("run", filepath.Join(l.dir, "suite.yaml"))
			if code != check.ExitUsage && code != check.ExitInconclusive {
				t.Errorf("exit %d\n%s", code, out)
			}
			for _, p := range []string{l.alerts, l.log} {
				if b, _ := os.ReadFile(p); len(b) != 0 {
					t.Errorf("something ran: %s", b)
				}
			}
		})
	}
}

func TestBrokenSIEMIsNotAPass(t *testing.T) {
	l := newLab(t)
	l.suite = strings.Replace(l.suite, "{file: "+l.alerts+"}", "{command: [\"false\"]}", 1)
	code, r := l.report()
	if code != check.ExitInconclusive {
		t.Errorf("exit %d", code)
	}
	for _, x := range r.Results {
		if x.Status != check.StatusInconclusive {
			t.Errorf("%s: %s", x.Variant, x.Status)
		}
	}
	if code, out, _ := l.run("doctor", filepath.Join(l.dir, "suite.yaml")); code != check.ExitInconclusive || !strings.Contains(out, "PROBLEM") {
		t.Errorf("doctor: exit %d\n%s", code, out)
	}
}

func TestOtherCommands(t *testing.T) {
	l := newLab(t)
	suite := filepath.Join(l.dir, "suite.yaml")
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"doctor", suite}, 0, "alerts can be read"},
		{[]string{"plan", suite}, 0, "look-alike near"},
		{[]string{"lint", filepath.Join(l.dir, "drill.yaml")}, 0, "2 attack variants"},
		{[]string{"cleanup"}, 0, "nothing to clean"},
		{[]string{"--version"}, 0, "test"},
		{[]string{"help"}, 0, "Exit codes"},
		{[]string{"lint"}, 2, ""}, {[]string{"plan"}, 2, ""}, {[]string{"doctor"}, 2, ""}, {[]string{"run"}, 2, ""},
		{[]string{"diff", "a"}, 2, ""}, {[]string{"diff", "/no", "/no"}, 2, ""}, {[]string{"nonsense"}, 2, ""}, {nil, 2, ""},
		{[]string{"run", "-o", "pdf=x", suite}, 2, ""}, {[]string{"run", suite, suite}, 2, ""},
		{[]string{"agent", "--host-log", "/no/such"}, 2, ""},
	} {
		if code, out, errOut := l.run(c.args...); code != c.code || !strings.Contains(out, c.want) {
			t.Errorf("%v: exit %d\n%s%s", c.args, code, out, errOut)
		}
	}
	if b, _ := os.ReadFile(l.alerts); len(b) != 0 {
		t.Error("a command that must not run anything ran a drill")
	}
}

func TestReportForms(t *testing.T) {
	l := newLab(t)
	_, r := l.report()
	evil := "<script>x</script>|\x1b[31m@all"
	r.Results[1].Rule, r.Results[1].Note = evil, evil
	r.Hosts[0].Error = evil
	for name, write := range report.Formats {
		var b bytes.Buffer
		if err := write(&b, r); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		s := b.String()
		if strings.Contains(s, "\x1b") || (strings.Contains(s, "<script>x") && name != "text" && name != "json") {
			t.Errorf("%s holds unescaped text", name)
		}
		switch name {
		case "json", "navigator":
			if !json.Valid(b.Bytes()) {
				t.Errorf("%s is not valid", name)
			}
		case "junit":
			var v struct {
				Failures int `xml:"failures,attr"`
			}
			if err := xml.Unmarshal(b.Bytes(), &v); err != nil || v.Failures != 1 {
				t.Errorf("junit: %v %+v", err, v)
			}
		}
	}
}

func TestDiff(t *testing.T) {
	l := newLab(t)
	_, r := l.report()
	write := func(name string, r *check.Report) string {
		p := filepath.Join(l.dir, name)
		b, _ := json.Marshal(r)
		_ = os.WriteFile(p, b, 0o600)
		return p
	}
	before := write("before", r)
	if code, out, _ := l.run("diff", before, before); code != 0 || !strings.Contains(out, "no change") {
		t.Errorf("%d %s", code, out)
	}
	worse := *r
	worse.Results = append([]check.Result(nil), r.Results...)
	worse.Results[0].Status = check.StatusMissed
	if code, out, _ := l.run("diff", before, write("worse", &worse)); code != check.ExitGaps || !strings.Contains(out, "WORSE") {
		t.Errorf("%d %s", code, out)
	}
	if code, out, _ := l.run("diff", write("worse", &worse), before); code != 0 || !strings.Contains(out, "better") {
		t.Errorf("%d %s", code, out)
	}
	gone := *r
	gone.Results = r.Results[1:]
	if code, out, _ := l.run("diff", before, write("gone", &gone)); code != check.ExitGaps || !strings.Contains(out, "gone") {
		t.Errorf("%d %s", code, out)
	}
}

func TestDailyTellsOnlyWhatIsNew(t *testing.T) {
	l := newLab(t)
	suite := filepath.Join(l.dir, "suite.yaml")
	if code, out, errOut := l.run("daily", suite); code != check.ExitGaps || !strings.Contains(out, "did not go off") {
		t.Fatalf("the first day: exit %d\n%s%s", code, out, errOut)
	}
	if code, out, _ := l.run("daily", suite); code != check.ExitGaps || strings.Contains(out, "did not go off") {
		t.Errorf("the second day tells it again: exit %d\n%s", code, out)
	}
	l.scope = strings.Replace(l.scope, "risk: [workspace]", "risk: [read-only]", 1)
	if code, out, errOut := l.run("daily", suite); code != check.ExitInconclusive && code != check.ExitUsage {
		t.Errorf("without permission: exit %d\n%s%s", code, out, errOut)
	}
	if b, _ := filepath.Glob(filepath.Join(l.dir, "results", "*.json")); len(b) != 2 {
		t.Errorf("kept results: %v", b)
	}
	if code, _, errOut := l.run("daily", "-message", suite); code != check.ExitUsage || !strings.Contains(errOut, "notify") {
		t.Errorf("exit %d\n%s", code, errOut)
	}
}

func TestScheduleNeedsKeptSecrets(t *testing.T) {
	l := newLab(t)
	l.suite = strings.Replace(l.suite, "files: {alerts: {file: "+l.alerts+"}}", "elastic: {elasticsearch: 'http://127.0.0.1:1', kibana: 'http://127.0.0.1:1', api_key_env: PF_TEST_KEY}", 1)
	t.Setenv("PF_TEST_KEY", "not-for-the-screen")
	code, out, errOut := l.run("schedule", "-at", "07:00", filepath.Join(l.dir, "suite.yaml"))
	if code != check.ExitUsage || !strings.Contains(errOut, "--keep-secrets") || strings.Contains(out+errOut, "not-for-the-screen") {
		t.Errorf("exit %d\n%s%s", code, out, errOut)
	}
}

func TestTestsAreListed(t *testing.T) {
	l := newLab(t)
	if code, out, _ := l.run("tests"); code != 0 || !strings.Contains(out, "linux-system") || !strings.Contains(out, "windows") {
		t.Errorf("exit %d\n%s", code, out)
	}
	if code, _, _ := l.run("tests", "other", l.dir); code != check.ExitUsage {
		t.Errorf("an unknown group: exit %d", code)
	}
}

// Passwords that cannot be read stop the check, and that is news.
func TestDailyWithoutItsSecretsIsTold(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the rights of a file work in another way")
	}
	l := newLab(t)
	if err := os.WriteFile(filepath.Join(l.dir, "secrets.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := l.run("daily", filepath.Join(l.dir, "suite.yaml"))
	if code != check.ExitInconclusive || !strings.Contains(out, "could not run at all") || !strings.Contains(errOut, "read by others") {
		t.Errorf("exit %d\n%s%s", code, out, errOut)
	}
}

// One account has one plan. Another suite must not lose it by accident.
func TestScheduleLeavesAnotherSuiteAlone(t *testing.T) {
	if runtime.GOOS != "linux" || os.Getuid() == 0 {
		t.Skip("it uses the units of a normal account on Linux")
	}
	l := newLab(t)
	home, bin := t.TempDir(), t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", home)
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	mine, theirs := filepath.Join(l.dir, "suite.yaml"), filepath.Join(l.dir, "other.yaml")
	if err := os.WriteFile(theirs, []byte(l.suite), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out, errOut := l.run("schedule", "-at", "07:00", theirs); code != 0 {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	for _, args := range [][]string{{"-off"}, {"-at", "08:00"}, {}} {
		if code, _, errOut := l.run(append(append([]string{"schedule"}, args...), mine)...); code == 0 || !strings.Contains(errOut, theirs) {
			t.Errorf("%v: exit %d\n%s", args, code, errOut)
		}
	}
	if code, out, _ := l.run("schedule", theirs); code != 0 || !strings.Contains(out, "07:00") {
		t.Errorf("the plan is gone: exit %d\n%s", code, out)
	}
}
